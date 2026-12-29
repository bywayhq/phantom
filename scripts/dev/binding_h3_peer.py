"""Stage the HTTP/3 binding peers and their isolated pinned runtime."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PEER_FILES = (
    "binding_upload_h3.py",
    "binding_headers_h3.py",
    "binding_websocket_h3.py",
    "binding_events_h3.py",
    "aioquic_versions.py",
    "loopback_tls.py",
)
CONNECT_UDP_ORIGIN = "binding_connect_udp_h3.py"
CONNECT_UDP_PEER_FILES = (
    "scripts/conformance/connect_udp_peer.py",
    "scripts/capture/reserved_ports.py",
)
CONNECT_UDP_REQUIREMENTS = ("h2==4.4.1", "hpack==4.2.0")


def copy_peer_file(source, destination):
    if source.is_symlink() or not source.is_file():
        raise ValueError("HTTP/3 peer fixture is missing or nonregular")
    shutil.copyfile(source, destination)


def peer_environment(root, directory, environment=None, *, connect_udp=False):
    environment = dict(os.environ if environment is None else environment)
    selected = environment.get("PHANTOM_H3_PEER_PYTHON")
    if selected:
        python = Path(selected).absolute()
        if not python.is_file():
            raise ValueError("HTTP/3 peer interpreter is missing")
    else:
        runtime = directory / "h3-runtime"
        subprocess.run(
            ["uv", "venv", "--python", "3.12.10", str(runtime)],
            check=True,
            timeout=180,
        )
        python = runtime / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        requirements = ["aioquic==1.10.0"]
        if connect_udp:
            requirements.extend(CONNECT_UDP_REQUIREMENTS)
        subprocess.run(
            ["uv", "pip", "install", "--python", str(python), *requirements],
            check=True,
            timeout=180,
        )
    identity = json.loads(
        subprocess.check_output(
            [
                str(python),
                "-I",
                "-c",
                "import aioquic,json,sys; print(json.dumps({'python':list(sys.version_info[:3]),'aioquic':aioquic.__version__}))",
            ],
            timeout=30,
        )
    )
    if tuple(identity["python"]) < (3, 12, 3) or identity["aioquic"] != "1.10.0":
        raise ValueError("HTTP/3 peer requires Python >=3.12.3 and aioquic 1.10.0")
    if connect_udp:
        expected = dict(item.split("==") for item in CONNECT_UDP_REQUIREMENTS)
        observed = json.loads(
            subprocess.check_output(
                [
                    str(python),
                    "-I",
                    "-c",
                    "from importlib.metadata import version; import json,sys; "
                    "print(json.dumps({name: version(name) for name in sys.argv[1:]}))",
                    *expected,
                ],
                timeout=30,
            )
        )
        if observed != expected:
            raise ValueError("CONNECT-UDP peer requires h2 4.4.1 and hpack 4.2.0")
    peer = directory / "h3-peer"
    peer.mkdir()
    for name in PEER_FILES:
        copy_peer_file(root / "scripts/conformance" / name, peer / name)
    environment["PHANTOM_H3_PEER_PYTHON"] = str(python)
    environment["PHANTOM_H3_PEER_SCRIPT"] = str(peer / PEER_FILES[0])
    environment["PHANTOM_HEADER_H3_PEER_SCRIPT"] = str(peer / "binding_headers_h3.py")
    environment["PHANTOM_WEBSOCKET_H3_PEER_SCRIPT"] = str(
        peer / "binding_websocket_h3.py"
    )
    environment["PHANTOM_EVENTS_H3_PEER_SCRIPT"] = str(peer / "binding_events_h3.py")
    if connect_udp:
        copy_peer_file(
            root / "scripts/conformance" / CONNECT_UDP_ORIGIN, peer / CONNECT_UDP_ORIGIN
        )
        module_root = directory / "connect-udp-peer"
        for name in CONNECT_UDP_PEER_FILES:
            destination = module_root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            copy_peer_file(root / name, destination)
        environment["PHANTOM_CONNECT_UDP_PEER_ROOT"] = str(module_root)
        environment["PHANTOM_CONNECT_UDP_ORIGIN_SCRIPT"] = str(
            peer / CONNECT_UDP_ORIGIN
        )
    return environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connect-udp", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("a test command is required")
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="phantom-h3-peer-") as temporary:
        environment = peer_environment(
            root, Path(temporary), connect_udp=args.connect_udp
        )
        subprocess.run(command, check=True, env=environment)


if __name__ == "__main__":
    main()
