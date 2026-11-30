"""Run the scheduled Chrome probes serially against their controlled peers."""

import argparse
import json
import platform
import re
import subprocess
from pathlib import Path

from . import run_matrix
from .fixture_file import write_atomically

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
PROBES = {
    "tls_resumption": ("sequential", "sequential-http1"),
    "quic_resumption": ("accept", "reject"),
    "proxy_route": ("http-proxy-hostname", "https-proxy-secure-hostname"),
    "http2_websocket": ("accept", "no-connect-protocol"),
    "sse_reconnect": ("id-then-close", "reconnect-204"),
}


def manifest(browser: Path, version: str, operating_system: str, output: Path):
    return {
        "operating_system": operating_system,
        "repeat": 2,
        "browsers": {"chrome": {"path": str(browser), "version": version}},
        "captures": [
            {
                "tool": tool,
                "browsers": ["chrome"],
                "scenarios": list(scenarios),
                "args": ["--headful", "--protocol", "h2"]
                if tool == "sse_reconnect"
                else ["--headful"],
                "output_dir": str(output / tool),
            }
            for tool, scenarios in PROBES.items()
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    try:
        version = subprocess.check_output([CHROME, "--version"], text=True).strip()
        match = re.fullmatch(r"Google Chrome ([0-9]+(?:\.[0-9]+){3})", version)
        if match is None:
            raise ValueError(f"unexpected Chrome version output: {version!r}")
        document = manifest(CHROME, match[1], platform.platform(), output)
        path = output / "matrix.json"
        write_atomically(path, json.dumps(document, indent=2) + "\n", encoding="utf-8")
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        result = {"status": "failed", "error": str(error), "probes": list(PROBES)}
        write_atomically(
            output / "results.json", json.dumps(result) + "\n", encoding="utf-8"
        )
        raise SystemExit(f"could not stage installed Chrome: {error}") from error
    return run_matrix.main(
        [
            str(path),
            "--jobs",
            "1",
            "--retries",
            "0",
            "--force",
            "--work-dir",
            str(output / "matrix-work"),
            "--results",
            str(output / "results.json"),
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
