"""Compare a staged Chrome catalog candidate with its controlled-peer capture."""

from __future__ import annotations

import argparse
import asyncio
import platform
import secrets
from pathlib import Path

from scripts.capture import probe, snapshot, snapshot_compare
from scripts.capture.cookie_crumbs import CaptureMetadata

from . import catalog_candidate


async def capture(selector: str, expected_id: str, output: Path):
    from phantom_http import AsyncClient, HostOverride, NetworkOptions, Profile, Trust

    profile = Profile.browser(selector)
    if profile.catalog_id != expected_id:
        raise ValueError("installed selector resolved to a different catalog row")
    (output / "resolved-profile.json").write_bytes(profile.export_json())

    certificate = snapshot.generate_certificate()
    token = secrets.token_hex(8)
    async with snapshot.serving(certificate, token, 0) as peer:
        https = f"https://{snapshot.HOSTNAME}:{peer.port}"
        http = f"http://{snapshot.HOST}:{peer.plain_port}"
        start = f"{https}/?run={token}"
        base_options = {
            "profile": profile,
            "context": "profile",
            "trust": Trust(roots=(certificate.der,)),
            "network": NetworkOptions(
                host_overrides=(HostOverride(snapshot.HOSTNAME, (snapshot.HOST,)),)
            ),
            "timeout_ms": 10000,
        }
        async with AsyncClient(protocol="h2", **base_options) as client:
            response = await client.get(start)
            if response.status != 200:
                raise ValueError("candidate HTTP/2 first navigation failed")
            await response.read(max_bytes=65536)
        async with AsyncClient(protocol="h3", **base_options) as client:
            response = await client.get(
                f"{https}/next?run={token}",
                headers=[("sec-fetch-site", "same-origin"), ("referer", start)],
            )
            if response.status != 200:
                raise ValueError("candidate HTTP/3 navigation failed")
            await response.read(max_bytes=65536)
        async with AsyncClient(protocol="h1", **base_options) as client:
            response = await client.get(
                f"{http}/plain?run={token}", headers=[("Sec-Fetch-Site", "cross-site")]
            )
            if response.status != 200:
                raise ValueError("candidate HTTP/1.1 navigation failed")
            await response.read(max_bytes=65536)
    metadata = CaptureMetadata(
        client="Phantom",
        client_version=selector,
        operating_system=platform.platform(),
        listen_address=f"tls+quic {snapshot.HOST}:{peer.port} plain {snapshot.HOST}:{peer.plain_port}",
        launch_mode="installed-library",
        launch_arguments=selector,
        firefox_preferences="none",
        profile_files="none",
    )
    return snapshot.render_snapshot(peer, metadata)


def comparable_fields(values, protocol, kind, occurrence=0):
    result = []
    for name, value in catalog_candidate.request_fields(
        values, protocol, kind, occurrence
    ):
        lower = name.lower()
        if lower in ("host", ":authority"):
            value = value.rsplit(":", 1)[0] + ":<port>"
        elif lower == ":path":
            value = value.split("?run=", 1)[0] + "?run=<token>"
        elif lower == "referer":
            value = (
                "https://server.phantom.test:<port>/?run=<token>"
                if value.startswith("https://server.phantom.test:")
                and "/?run=" in value
                else value
            )
        result.append((name, value))
    return result


def compare(candidate, samples):
    outputs = {}
    for layer in catalog_candidate.STARTUP:
        actual = snapshot_compare.read_layer(candidate, layer)
        differences = []
        for sample in samples:
            expected = snapshot_compare.read_layer(sample.values, layer)
            if actual is None or expected is None:
                differences.append("required peer observation missing")
            else:
                differences.extend(
                    snapshot_compare.layer_differences(
                        layer, actual, expected, "chrome"
                    )
                )
        outputs[layer] = list(dict.fromkeys(differences))
    for protocol, kind, label in (
        ("h2", "start", "h2_start"),
        ("h3", "next", "h3_next"),
        ("http/1.1", "plain", "h1_plain"),
    ):
        actual = comparable_fields(candidate, protocol, kind)
        differences = []
        for sample in samples:
            expected = comparable_fields(sample.values, protocol, kind)
            if actual != expected:
                difference = {"expected": expected, "actual": actual}
                if difference not in differences:
                    differences.append(difference)
        outputs[f"{label}_fields"] = differences
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    result = {"status": "failed"}
    try:
        row, samples = catalog_candidate.plan(args.report.resolve())
        result["evidence_key"] = row["evidence_key"]
        result["candidate_id"] = row["id"]
        if not catalog_candidate.eligible(row):
            raise ValueError("report has unresolved wire layers")
        if platform.system() == "Windows":
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        rendered = asyncio.run(capture(row["selector"], row["id"], args.output))
        path = args.output / "peer-snapshot.txt"
        snapshot.write_text_fixture(path, rendered)
        differences = compare(probe.read_fields(rendered), samples)
        result["differences"] = differences
        result["status"] = "different" if any(differences.values()) else "match"
        artifact = probe.Artifact(path)
        artifact.hash_file()
        result["peer_snapshot"] = artifact.describe(args.output)
        artifact = probe.Artifact(args.output / "resolved-profile.json")
        artifact.hash_file()
        result["resolved_profile"] = artifact.describe(args.output)
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
    catalog_candidate.write_json(args.output / "verification.json", result)
    print(f"catalog candidate verification: {result['status']}")
    if result.get("error"):
        print(result["error"])
    for layer, changes in result.get("differences", {}).items():
        print(f"{layer}: {'different' if changes else 'match'}")
    return int(result["status"] != "match")


if __name__ == "__main__":
    raise SystemExit(main())
