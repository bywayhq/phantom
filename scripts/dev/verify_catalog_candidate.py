"""Compare a staged catalog candidate with its controlled-peer capture."""

from __future__ import annotations

import argparse
import asyncio
import platform
import re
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
        next_url = f"{https}/next?run={token}"
        next_headers = [("sec-fetch-site", "same-origin"), ("referer", start)]
        async with AsyncClient(protocol="h2", **base_options) as client:
            response = await client.get(start, headers=[("sec-fetch-user", "?1")])
            if response.status != 200:
                raise ValueError("candidate HTTP/2 first navigation failed")
            await response.read(max_bytes=65536)
            response = await client.get(next_url, headers=next_headers)
            if response.status != 200:
                raise ValueError("candidate HTTP/2 follow-up navigation failed")
            await response.read(max_bytes=65536)
        async with AsyncClient(protocol="h3", **base_options) as client:
            # The browser's follow-up has already received Accept-CH from this
            # origin. Replay that exchange on the explicitly selected route.
            response = await client.get(start)
            if response.status != 200:
                raise ValueError("candidate HTTP/3 hint negotiation failed")
            await response.read(max_bytes=65536)
            response = await client.get(next_url, headers=next_headers)
            if response.status != 200:
                raise ValueError("candidate HTTP/3 navigation failed")
            await response.read(max_bytes=65536)
            # The browser can arrive at /next over H2 before it navigates to
            # the same page on H3. Replay that referrer as a separate request.
            response = await client.get(
                next_url,
                headers=[("sec-fetch-site", "same-origin"), ("referer", next_url)],
            )
            if response.status != 200:
                raise ValueError("candidate HTTP/3 repeated navigation failed")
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


def comparable_fields(
    values, protocol, kind, browser, *, occurrence=0, allow_missing=False
):
    result = []
    for name, value in catalog_candidate.request_fields(
        values, protocol, kind, occurrence, allow_missing=allow_missing
    ):
        lower = name.lower()
        if lower in ("host", ":authority"):
            value = value.rsplit(":", 1)[0] + ":<port>"
        elif lower == ":path":
            value = value.split("?run=", 1)[0] + "?run=<token>"
        elif lower == "referer":
            value = re.sub(
                r"^https://server\.phantom\.test:[0-9]+(/(?:next)?)\?run=[0-9a-f]+$",
                r"https://server.phantom.test:<port>\1?run=<token>",
                value,
            )
        elif lower == "user-agent" and values["launch_mode"] == "headless":
            # Headless Chromium changes only the product in this field. The
            # catalog sends what the headed browser sends.
            value = value.replace(" HeadlessChrome/", " Chrome/")
        elif (
            browser == "brave"
            and lower == "accept-language"
            and re.fullmatch(r"en-US,en;q=0\.[5-9]", value)
        ):
            # Brave varies the fallback weight across captures; retain locale,
            # field name and position and reject weights outside its range.
            value = "en-US,en;q=<observed range>"
        result.append((name, value))
    return result


def startup_layer(values, layer):
    data = snapshot_compare.read_layer(values, layer)
    if layer != "h2" or data is None:
        return data
    # Startup is delimited by the first HEADERS. A SETTINGS ACK is a response
    # to the peer and can fall on either side of that delimiter. Still compare
    # the total ACKs for the connection and every other frame byte and order.
    frames = [
        data.pop(f"frame_{index}_hex") for index in range(int(data["frame_count"]))
    ]
    startup = [
        frame
        for index, frame in enumerate(frames)
        if index == 0 or frame != "000000040100000000"
    ]
    data["frame_count"] = str(len(startup))
    data["settings_ack_count"] = sum(
        value == "type:SETTINGS,flags:0x01,stream:0"
        for key, value in values.items()
        if key.startswith("h2.client_frame_")
    )
    data.update({f"frame_{index}_hex": frame for index, frame in enumerate(startup)})
    return data


def compare(candidate, samples, browser="chrome"):
    outputs = {}
    for layer in catalog_candidate.STARTUP:
        actual = startup_layer(candidate, layer)
        differences = []
        for sample in samples:
            expected = startup_layer(sample.values, layer)
            if actual is None or expected is None:
                differences.append("required peer observation missing")
            else:
                differences.extend(
                    snapshot_compare.layer_differences(layer, actual, expected, browser)
                )
        outputs[layer] = list(dict.fromkeys(differences))
    for protocol, kind, label in (
        ("h2", "start", "h2_start"),
        ("h2", "next", "h2_next"),
        ("h3", "next", "h3_next"),
        ("http/1.1", "plain", "h1_plain"),
    ):
        optional = label == "h2_next"
        expected_fields = [
            comparable_fields(
                sample.values, protocol, kind, browser, allow_missing=optional
            )
            for sample in samples
        ]
        if optional:
            # A browser may take this route while its H3 connection starts.
            # Compare every observed H2 follow-up, independent of its frequency.
            expected_fields = [fields for fields in expected_fields if fields]
            if not expected_fields:
                continue
        actual = comparable_fields(
            candidate, protocol, kind, browser, allow_missing=optional
        )
        differences = []
        for expected in expected_fields:
            repeated = (
                label == "h3_next"
                and (
                    "referer",
                    "https://server.phantom.test:<port>/next?run=<token>",
                )
                in expected
            )
            observed = (
                comparable_fields(
                    candidate, protocol, kind, browser, occurrence=1, allow_missing=True
                )
                if repeated
                else actual
            )
            if observed != expected:
                difference = {"expected": expected, "actual": observed}
                if difference not in differences:
                    differences.append(difference)
        outputs[f"{label}_fields"] = differences
    return outputs


def read_catalog_samples(selector: str, directory: Path):
    catalog, _ = catalog_candidate.document(catalog_candidate.CATALOG / "profiles.json")
    row = next(
        (item for item in catalog["profiles"] if item["selector"] == selector), None
    )
    if row is None:
        raise ValueError("selector has no catalog declaration")
    browser, build, _, _ = row["id"].split("/")
    samples = [
        probe.read_sample(directory / f"snapshot-{index}.txt", browser)
        for index in range(1, 4)
    ]
    if any(sample.artifact.error or sample.problems for sample in samples):
        raise ValueError("catalog row requires three complete observations")
    if len({sample.artifact.sha256 for sample in samples}) != 3:
        raise ValueError("catalog row requires three distinct observations")
    if {sample.values["client_version"] for sample in samples} != {build}:
        raise ValueError("observations do not match the catalog build")
    return row, samples, browser


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source", type=Path, help="probe report or retained sample directory"
    )
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--selector", help="verify a declared row against a sample directory"
    )
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    result = {"status": "failed"}
    try:
        if args.selector:
            row, samples, browser = read_catalog_samples(args.selector, args.source)
            result["samples"] = [
                sample.artifact.describe(args.source) for sample in samples
            ]
        else:
            row, samples = catalog_candidate.plan(args.source.resolve())
            result["evidence_key"] = row["evidence_key"]
            if row["action"] != "verify":
                raise ValueError("stage the captured catalog row before verification")
            report, _ = catalog_candidate.document(args.source.resolve())
            browser = catalog_candidate.report_target(report).browser.key
        result["candidate_id"] = row["id"]
        if platform.system() == "Windows":
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        rendered = asyncio.run(capture(row["selector"], row["id"], args.output))
        path = args.output / "peer-snapshot.txt"
        snapshot.write_text_fixture(path, rendered)
        differences = compare(probe.read_fields(rendered), samples, browser)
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
