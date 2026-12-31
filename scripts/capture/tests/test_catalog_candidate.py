"""Qualify a retained Chrome candidate and its duplicate-draft lookup."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.capture import probe, vendor_stable
from scripts.dev import (
    catalog_candidate,
    publish_catalog_candidate,
    verify_catalog_candidate,
)

ROOT = Path(__file__).resolve().parents[3]
REPORT = ROOT / (
    "fixtures/snapshots/issue-486/chrome/158.0.8127.37/macos-arm64/report.json"
)
PATCH_REPORT = REPORT.parents[2] / "158.0.8127.88/macos-arm64/report.json"
WINDOWS_REPORT = REPORT.parents[2] / "159.0.8154.59/windows-x64/report.json"
LINUX_SAMPLES = REPORT.parents[2] / "158.0.8127.88/headed-linux-x64"
# Two hosted captures of the same stable package. In the second, one sample's
# follow-up navigation also arrived on HTTP/2.
LINUX_REPORT = REPORT.parents[2] / "159.0.8154.112/linux-x64/report.json"
LINUX_FOLLOW_UP_REPORT = (
    REPORT.parents[2] / "159.0.8154.112/follow-up-linux-x64/report.json"
)
RETAINED = ROOT / "fixtures/snapshots/catalog"
# Candidates the hosted macOS workflow planned and published.
PUBLISHED_MACOS = (
    "44c84717b42063424b19c87813c5dc49c54ae8286b328da45180651c6f39f246",
    "6028889013fa9c4c9edefea4e6b5a765d230e87345fe6d8664ca5280aec27980",
    "fd0fec7dbff81cba467a7b75111ad725130b857a1dac7144326da247435febb6",
)
# The candidate the hosted Linux workflow planned and verified on a branch.
PUBLISHED_LINUX = "2f5a15e4782bdfcbfb0fb56d3fd750755877e165058c4a09c46dc6174ccafefa"
# The candidate planned from the retained hosted Windows report.
PUBLISHED_WINDOWS = "0fad6de093287ca941e93665799a3c8ff003b13819c4100c2138a3708c492547"
COLLECTIONS = (
    ("profiles.json", "profiles"),
    ("client-hints-components.json", "components"),
    ("request-templates.json", "templates"),
)


def read_catalog(root):
    return {
        collection: json.loads((root / filename).read_bytes())[collection]
        for filename, collection in COLLECTIONS
    }


def restage(test, report, slug, browser="chrome"):
    """Plan and stage a report in a scratch checkout that lacks its row.

    Returns the plan, the catalog entries the stage added, the committed
    entries with the same identifiers, the changelog and the retained bytes.
    """
    committed = read_catalog(ROOT / catalog_candidate.CATALOG)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        catalog = work / catalog_candidate.CATALOG
        shutil.copytree(ROOT / catalog_candidate.CATALOG, catalog)
        shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
        row, _ = catalog_candidate.plan(report)
        prefix = f"{browser}_{slug}_{row['evidence_key'][:12]}"
        removed = {row["id"], f"{prefix}_hints", f"{prefix}_navigation"}
        for filename, collection in COLLECTIONS:
            doc = json.loads((catalog / filename).read_bytes())
            doc[collection] = [
                item for item in doc[collection] if item["id"] not in removed
            ]
            catalog_candidate.write_json(catalog / filename, doc)
        before = read_catalog(catalog)
        with patch.object(catalog_candidate, "CATALOG", catalog):
            row, samples = catalog_candidate.plan(report)
        previous = Path.cwd()
        try:
            os.chdir(work)
            catalog_candidate.stage(row, samples, report)
            first = {
                path: path.read_bytes() for path in work.rglob("*") if path.is_file()
            }
            catalog_candidate.stage(row, samples, report)
            second = {
                path: path.read_bytes() for path in work.rglob("*") if path.is_file()
            }
        finally:
            os.chdir(previous)
        test.assertEqual(first, second)
        after = read_catalog(catalog)
        added = {
            collection: [item for item in after[collection] if item["id"] in removed]
            for collection in after
        }
        for collection, entries in after.items():
            test.assertEqual(
                [item for item in entries if item["id"] not in removed],
                before[collection],
            )
        notes = (work / "CHANGELOG.md").read_text(encoding="utf-8")
        retained = work / "fixtures" / "snapshots" / "catalog" / row["evidence_key"]
        evidence = {
            path.relative_to(retained).as_posix(): path.read_bytes()
            for path in retained.rglob("*")
            if path.is_file()
        }
    return SimpleNamespace(
        row=row,
        added=added,
        committed={
            collection: [item for item in entries if item["id"] in removed]
            for collection, entries in committed.items()
        },
        changelog=notes,
        evidence=evidence,
    )


def linux_capture(test):
    """Write the report of a hosted Linux probe over the baseline's samples.

    The baseline samples were retained without their probe report, so this
    lays them out as the workflow artifact does, with a manifest and a log
    beside the report.
    """
    scratch = tempfile.TemporaryDirectory()
    test.addCleanup(scratch.cleanup)
    directory = Path(scratch.name).resolve()
    provenance = json.loads((LINUX_SAMPLES / "provenance.json").read_bytes())
    (directory / "samples").mkdir()
    samples = []
    for index in (1, 2, 3):
        path = directory / "samples" / f"snapshot-{index}.txt"
        shutil.copyfile(LINUX_SAMPLES / f"snapshot-{index}.txt", path)
        samples.append(probe.read_sample(path, "chrome"))
    catalog_candidate.write_json(
        directory / "matrix.json",
        {"operating_system": provenance["operating_system"], "repeat": 3},
    )
    log = directory / "m" / "logs" / "snapshot-chrome.1.log"
    log.parent.mkdir(parents=True)
    log.write_text("captured\n", encoding="utf-8")
    artifacts = [probe.Artifact(directory / "matrix.json"), probe.Artifact(log)]
    for artifact in artifacts:
        artifact.hash_file()
    manifest, log = (artifact.describe(directory) for artifact in artifacts)
    baseline, evidence = probe.read_baseline(
        catalog_candidate.TARGETS["chrome", "linux-x64"].baseline.resolve(),
        "linux-x64",
        directory,
    )
    report = probe.build_report(
        baseline,
        evidence,
        samples,
        mode="capture",
        output_dir=directory,
        capture={
            "manifest_artifact": manifest,
            # The probe is given the binary that the package's launcher runs.
            "browser_artifact": {
                "path": provenance["browser_binary"],
                "sha256": provenance["browser_binary_sha256"],
                "error": None,
            },
            "browser_launcher_artifact": {
                "path": provenance["browser_launcher"],
                "sha256": provenance["browser_launcher_sha256"],
                "error": None,
            },
            "hosted_runner": {"run_id": provenance["run_id"]},
            "logs": [log],
        },
    )
    catalog_candidate.write_json(directory / "report.json", report)
    return directory / "report.json"


# The rows the hosted family-windows job planned and verified on a branch:
# the retained report, the evidence key, the selector and the base row.
LANDED_FAMILY = [
    (
        "edge",
        "edge/159.0.4402.55/windows-x64/report.json",
        "82b60c4a4703e2e5e995a7f50bd991178929ce71dbae327472d5af4e261c6c1a",
        "edge-159-windows",
        '"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "brave",
        "brave/159.1.101.68/windows-x64/report.json",
        "0d44c00c0a12044a470f8608052301c18ee6a636f3734435d5473190b5a4d0a1",
        "brave-159-windows",
        '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "opera",
        "opera/142.0.6098.63/windows-x64/report.json",
        "d8a00ed7719e7e2b7e43d09bf9d12eae503058c6fba305b94ffae78570351952",
        "opera-142-windows",
        '"Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    # From the hosted family-linux job. Its base row is Edge's Windows row.
    (
        "edge",
        "edge/159.0.4402.72/linux-x64/report.json",
        "6d1b860a9c2e5c53749777ce8ec39c42ebe6291ca611aac80fba75df94d736ea",
        "edge-159-linux",
        '"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "brave",
        "brave/159.1.101.68/linux-x64/report.json",
        "de7cbe3417239343c241b894f1f4ae916cdaada842768e5ff08dd87c70156b5a",
        "brave-159-linux",
        '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "opera",
        "opera/143.0.6115.8/linux-x64/report.json",
        "8c254f652bdd02d1701aac2c98482150beb2471366766f1a7f5fa0a719e69229",
        "opera-143-linux",
        '"Chromium";v="160", "Opera";v="143", "Not)A;Brand";v="99"',
    ),
    # Captured on a local Mac. Each base row is the browser's Windows row.
    (
        "edge",
        "edge/159.0.4402.72/macos-arm64/report.json",
        "b5d5ef2b46cd2c3214e8dcd7c3e63ad2205dec4369b20a26450150729516a3a9",
        "edge-159-macos",
        '"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "brave",
        "brave/159.1.101.68/macos-arm64/report.json",
        "09d65c11ab1e7cb1663f972abbfce9248849ed132e062976062baf4eb2ababb1",
        "brave-159-macos",
        '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
    (
        "opera",
        "opera/142.0.6098.63/macos-arm64/report.json",
        "b0a54b4299d65afbbfa9f7b34a06568ae5392d7486a2c4626e6cc872db31d160",
        "opera-142-macos",
        '"Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159"',
    ),
]
# The headed samples each family baseline pins, and the row authored by hand
# for that build.
FAMILY = {
    "edge": ("edge/157.0.4341.60", "edge-157-windows"),
    "brave": ("brave/158.1.100.59", "brave-158-windows"),
    "opera": ("opera/139.0.6053.38", "opera-139-windows"),
}


def family_capture(test, browser, source=None, *, sample_browser=None):
    """Write the report of a hosted Windows probe over retained headed samples.

    The samples were retained without a probe report, so this lays them out
    as the workflow artifact does. `source` and `sample_browser` give samples
    of another browser, relabelled as the capture tool would label them if it
    were told to start `browser` and given that other browser's executable.
    """
    scratch = tempfile.TemporaryDirectory()
    test.addCleanup(scratch.cleanup)
    directory = Path(scratch.name).resolve()
    source = source or (
        ROOT
        / "fixtures/snapshots/issue-486"
        / FAMILY[browser][0]
        / "headed-windows-x64"
    )
    names = probe.CLIENT_NAMES
    (directory / "samples").mkdir()
    samples = []
    for index in (1, 2, 3):
        path = directory / "samples" / f"snapshot-{index}.txt"
        text = (source / f"snapshot-{index}.txt").read_bytes()
        if sample_browser:
            was = f"\nclient={names[sample_browser]}\n".encode()
            test.assertEqual(text.count(was), 1)
            text = text.replace(was, f"\nclient={names[browser]}\n".encode())
        path.write_bytes(text)
        samples.append(probe.read_sample(path, browser))
    catalog_candidate.write_json(directory / "matrix.json", {"repeat": 3})
    log = directory / "matrix-work" / "logs" / f"snapshot-{browser}.1.log"
    log.parent.mkdir(parents=True)
    log.write_text("captured\n", encoding="utf-8")
    artifacts = [probe.Artifact(directory / "matrix.json"), probe.Artifact(log)]
    for artifact in artifacts:
        artifact.hash_file()
    manifest, log = (artifact.describe(directory) for artifact in artifacts)
    baseline, evidence = probe.read_baseline(
        catalog_candidate.TARGETS[browser, "windows-x64"].baseline.resolve(),
        "windows-x64",
        directory,
    )
    report = probe.build_report(
        baseline,
        evidence,
        samples,
        mode="capture",
        output_dir=directory,
        capture={
            "manifest_artifact": manifest,
            "browser_artifact": {"path": "browser.exe", "sha256": "0" * 64},
            "hosted_runner": {"run_id": "1"},
            "logs": [log],
        },
    )
    catalog_candidate.write_json(directory / "report.json", report)
    return directory / "report.json"


def changelog_with(entry):
    original = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    return original.replace("## Unreleased\n", f"## Unreleased\n\n{entry}\n", 1)


class CatalogCandidateTests(unittest.TestCase):
    def test_known_build_with_fresh_evidence_uses_declared_profile(self):
        row, samples = catalog_candidate.plan(REPORT)
        # A recapture has different sample digests and no matching receipt.
        row["evidence_key"] = "0" * 64
        catalog_candidate.stage(row, samples, REPORT)
        self.assertEqual(row["action"], "verify")
        self.assertEqual(row["selector"], "chrome-158-macos")

    def test_new_patch_build_gets_a_distinct_selector(self):
        profiles, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "profiles.json"
        )
        profiles["profiles"] = [
            item
            for item in profiles["profiles"]
            if item["metadata"]["identity"].get("build") != "158.0.8127.88"
        ]
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory)
            catalog_candidate.write_json(catalog / "profiles.json", profiles)
            with patch.object(catalog_candidate, "CATALOG", catalog):
                row, _ = catalog_candidate.plan(PATCH_REPORT)
        self.assertEqual(row["action"], "add")
        self.assertEqual(row["selector"], "chrome-158-0-8127-88-macos")
        self.assertEqual(row["variant"], "b0x8127x88")

    def test_peer_settings_ack_may_precede_the_first_request(self):
        _, samples = catalog_candidate.plan(REPORT)
        observed = samples[0].values
        candidate = {
            **observed,
            "h2.frame_count": "3",
            "h2.frame_1_hex": "000000040100000000",
            "h2.frame_2_hex": observed["h2.frame_1_hex"],
        }
        compare = verify_catalog_candidate.compare
        self.assertFalse(any(compare(candidate, samples).values()))
        changed_window = {**candidate, "h2.frame_2_hex": "00000408000000000000ef0002"}
        self.assertTrue(compare(changed_window, samples)["h2"])
        malformed_ack = {**candidate, "h2.frame_1_hex": "000000040100000001"}
        self.assertTrue(compare(malformed_ack, samples)["h2"])
        missing_ack = {
            key: value
            for key, value in observed.items()
            if value != "type:SETTINGS,flags:0x01,stream:0"
        }
        self.assertTrue(compare(missing_ack, samples)["h2"])

    def test_headless_samples_expect_the_headed_user_agent(self):
        _, samples, browser = verify_catalog_candidate.read_catalog_samples(
            "chrome-158-windows",
            ROOT / "fixtures/snapshots/issue-486/chrome/158.0.8127.89/windows-x64",
        )
        observed = samples[0].values
        self.assertEqual(observed["launch_mode"], "headless")
        # Samples retain field bytes as hexadecimal.
        headed = {
            key: value.replace(b" HeadlessChrome/".hex(), b" Chrome/".hex())
            for key, value in observed.items()
        }
        headed["launch_mode"] = "installed-library"
        self.assertNotEqual(headed, {**observed, "launch_mode": "installed-library"})
        compare = verify_catalog_candidate.compare
        fields = ("h2_start_fields", "h3_next_fields", "h1_plain_fields")
        matched = compare(headed, samples, browser)
        self.assertEqual([matched[name] for name in fields], [[], [], []])
        # A library that names the headless product does not match.
        headless = compare(
            {**observed, "launch_mode": "installed-library"}, samples, browser
        )
        self.assertTrue(all(headless[name] for name in fields))

    def test_headed_edge_samples_match_the_headless_row(self):
        row = ROOT / "fixtures/snapshots/issue-486/edge/157.0.4341.60"
        _, headless, browser = verify_catalog_candidate.read_catalog_samples(
            "edge-157-windows", row / "windows-x64"
        )
        _, headed, _ = verify_catalog_candidate.read_catalog_samples(
            "edge-157-windows", row / "headed-windows-x64"
        )
        self.assertEqual({s.values["launch_mode"] for s in headless}, {"headless"})
        self.assertEqual({s.values["launch_mode"] for s in headed}, {"headful"})
        for sample in headed:
            differences = verify_catalog_candidate.compare(
                sample.values, headless, browser
            )
            self.assertFalse(any(differences.values()), differences)

    def test_linux_row_sends_the_hints_of_installed_chrome(self):
        samples = [
            probe.read_sample(
                ROOT
                / "fixtures/snapshots/issue-486/chrome/158.0.8127.88"
                / f"headed-linux-x64/snapshot-{index}.txt",
                "chrome",
            )
            for index in range(1, 4)
        ]
        self.assertEqual({s.values["launch_mode"] for s in samples}, {"headful"})
        hints, user_agent = catalog_candidate.captured_values(samples)
        self.assertIn(" Chrome/158.0.0.0 ", user_agent)
        components, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "client-hints-components.json"
        )
        row = next(
            item
            for item in components["components"]
            if item["id"] == "chrome_linux_158_client_hints"
        )
        # Chrome for Testing omits the "Google Chrome" brand; the row does not.
        self.assertEqual(row["values"]["hints"], hints)

    def headed_differences(self, selector, row, headless, headed):
        row = ROOT / "fixtures/snapshots/issue-486" / row
        _, retained, browser = verify_catalog_candidate.read_catalog_samples(
            selector, row / headless
        )
        _, samples, _ = verify_catalog_candidate.read_catalog_samples(
            selector, row / headed
        )
        self.assertEqual({s.values["launch_mode"] for s in retained}, {"headless"})
        self.assertEqual({s.values["launch_mode"] for s in samples}, {"headful"})
        return [
            verify_catalog_candidate.compare(sample.values, retained, browser)
            for sample in samples
        ]

    def test_headed_pinned_samples_match_their_headless_rows(self):
        chrome = "chrome/157.0.8103.78"
        for selector, row, headless, headed in (
            (
                "chrome-157-windows",
                chrome,
                "release-windows-x64",
                "headed-release-windows-x64",
            ),
            ("chrome-157-linux", chrome, "linux-x64", "headed-linux-x64"),
            (
                "chrome-158-windows",
                "chrome/158.0.8127.89",
                "windows-x64",
                "headed-stable-windows-x64",
            ),
            (
                "chrome-157-linux",
                chrome,
                "release-linux-x64",
                "headed-release-linux-x64",
            ),
            (
                "brave-157-windows",
                "brave/157.1.99.57",
                "windows-x64",
                "headed-windows-x64",
            ),
            (
                "brave-158-windows",
                "brave/158.1.100.59",
                "windows-x64",
                "headed-windows-x64",
            ),
            (
                "opera-139-windows",
                "opera/139.0.6053.38",
                "windows-x64",
                "headed-windows-x64",
            ),
        ):
            with self.subTest(selector=selector, headed=headed):
                for differences in self.headed_differences(
                    selector, row, headless, headed
                ):
                    self.assertFalse(any(differences.values()), differences)

    def test_windows_158_row_sends_the_hints_of_headed_stable_chrome(self):
        _, samples, _ = verify_catalog_candidate.read_catalog_samples(
            "chrome-158-windows",
            ROOT
            / "fixtures/snapshots/issue-486/chrome/158.0.8127.89"
            / "headed-stable-windows-x64",
        )
        self.assertEqual({s.values["client"] for s in samples}, {"Google Chrome"})
        self.assertEqual({s.values["launch_mode"] for s in samples}, {"headful"})
        hints, user_agent = catalog_candidate.captured_values(samples)
        self.assertIn(" Chrome/158.0.0.0 ", user_agent)
        components, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "client-hints-components.json"
        )
        row = next(
            item
            for item in components["components"]
            if item["id"] == "chrome_windows_158_client_hints"
        )
        self.assertEqual(row["values"]["hints"], hints)

    def navigation_requests(self, values, browser, masked):
        """Each navigation request of a sample by route, hiding `masked` values."""
        found = set()
        for protocol, kind in (
            ("h2", "start"),
            ("h2", "next"),
            ("h3", "next"),
            ("http/1.1", "plain"),
        ):
            occurrence = 0
            while fields := verify_catalog_candidate.comparable_fields(
                values,
                protocol,
                kind,
                browser,
                occurrence=occurrence,
                allow_missing=True,
            ):
                shown = tuple(
                    (name, "<masked>" if name.lower() in masked else value)
                    for name, value in fields
                )
                found.add((protocol, kind, shown))
                occurrence += 1
        return found

    def test_headed_stable_chrome_157_sends_the_brand_lists_of_its_row(self):
        # The retained samples of these rows are Chrome for Testing, which
        # names no Google Chrome brand. Stable Chrome names it, in the lists
        # the catalog sends. `varies` names the values that follow the patch
        # build or the capture host rather than the row.
        brands = {"sec-ch-ua", "sec-ch-ua-full-version-list"}
        chrome = ROOT / "fixtures/snapshots/issue-486/chrome"
        components, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "client-hints-components.json"
        )
        for selector, stable, retained, varies in (
            (
                "chrome-157-macos",
                "157.0.8103.79/headed-stable-macos-arm64/samples",
                "157.0.8103.78/release-macos-arm64/samples",
                {"sec-ch-ua-full-version", "sec-ch-ua-platform-version"},
            ),
            (
                "chrome-157-linux",
                "157.0.8103.78/headed-stable-linux-x64",
                "157.0.8103.78/release-linux-x64",
                set(),
            ),
            (
                "chrome-157-windows",
                "157.0.8103.79/headed-stable-windows-x64",
                "157.0.8103.78/release-windows-x64",
                {"sec-ch-ua-full-version"},
            ),
        ):
            with self.subTest(selector=selector):
                row, expected, browser = verify_catalog_candidate.read_catalog_samples(
                    selector, chrome / retained
                )
                samples = [
                    probe.read_sample(
                        chrome / stable / f"snapshot-{index}.txt", browser
                    )
                    for index in range(1, 4)
                ]
                build = stable.split("/")[0]
                for sample in samples:
                    self.assertFalse(sample.artifact.error or sample.problems)
                    values = sample.values
                    self.assertEqual(values["client"], "Google Chrome")
                    self.assertEqual(values["client_version"], build)
                    self.assertEqual(values["launch_mode"], "headful")
                    differences = verify_catalog_candidate.compare(
                        values, expected, browser
                    )
                    for layer in catalog_candidate.STARTUP:
                        self.assertEqual(differences[layer], [], layer)
                masked = brands | varies
                known = set().union(
                    *(
                        self.navigation_requests(sample.values, browser, masked)
                        for sample in expected
                    )
                )
                for sample in samples:
                    requests = self.navigation_requests(sample.values, browser, masked)
                    self.assertLessEqual(
                        {("h2", "start"), ("h3", "next"), ("http/1.1", "plain")},
                        {(protocol, kind) for protocol, kind, _ in requests},
                    )
                    self.assertLessEqual(requests, known)

                hints, user_agent = catalog_candidate.captured_values(samples)
                self.assertIn(" Chrome/157.0.0.0 ", user_agent)
                platform = selector.rsplit("-", 1)[1]
                component = next(
                    item
                    for item in components["components"]
                    if item["id"] == f"chrome_{platform}_157_client_hints"
                )
                catalog_build = row["id"].split("/")[1]
                observed = {hint["name"]: hint for hint in hints}
                cataloged = {
                    hint["name"]: hint for hint in component["values"]["hints"]
                }
                self.assertEqual(list(observed), list(cataloged))
                self.assertEqual(
                    observed["sec-ch-ua"]["value"]["value"],
                    '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"',
                )
                for name, hint in cataloged.items():
                    if name == "sec-ch-ua-platform-version" and name in varies:
                        continue
                    # A later patch build changes the build number and nothing else.
                    text = json.dumps(hint).replace(catalog_build, build)
                    self.assertEqual(observed[name], json.loads(text), name)

    def test_headed_chrome_for_testing_158_differs_from_stable_in_brands_only(self):
        # Chrome for Testing names no Google Chrome brand.
        brands = {"sec-ch-ua", "sec-ch-ua-full-version-list"}
        for differences in self.headed_differences(
            "chrome-158-windows",
            "chrome/158.0.8127.89",
            "windows-x64",
            "headed-cft-release-windows-x64",
        ):
            changed = {layer for layer, found in differences.items() if found}
            self.assertEqual(
                changed, {"h2_start_fields", "h3_next_fields", "h1_plain_fields"}
            )
            for layer in changed:
                for difference in differences[layer]:
                    expected, actual = difference["expected"], difference["actual"]
                    self.assertEqual(
                        [name for name, _ in expected], [name for name, _ in actual]
                    )
                    pairs = [
                        (name, was, now)
                        for (name, was), (_, now) in zip(expected, actual, strict=True)
                        if was != now
                    ]
                    self.assertLessEqual({name for name, _, _ in pairs}, brands)
                    for _, was, now in pairs:
                        self.assertIn("Google Chrome", was)
                        self.assertNotIn("Google Chrome", now)
                        self.assertIn('"Chromium";v="158', now)

    def test_follow_up_observed_on_http2_is_verified(self):
        report = REPORT.parents[2] / "157.0.8103.78/release-macos-arm64/report.json"
        _, samples = catalog_candidate.plan(report)
        compare = verify_catalog_candidate.compare
        observed_on_http2 = samples[1].values
        self.assertEqual(compare(observed_on_http2, samples)["h2_next_fields"], [])
        expected = compare(samples[0].values, samples)
        self.assertTrue(expected["h2_next_fields"])
        self.assertEqual(len(expected["h3_next_fields"]), 1)
        self.assertIn(
            ("referer", "https://server.phantom.test:<port>/next?run=<token>"),
            expected["h3_next_fields"][0]["expected"],
        )

    def plan_with_changed_http2_request(self, kind):
        """Plan the macOS capture after reordering one HTTP/2 request's fields."""
        report = REPORT.parents[2] / "157.0.8103.78/release-macos-arm64/report.json"
        read_capture = catalog_candidate.read_capture

        def changed(path):
            report, artifacts, samples = read_capture(path)
            values = samples[1].values
            key = next(
                f"request_{index}"
                for index in range(int(values["request_count"]))
                if values[f"request_{index}"].startswith("protocol:h2,")
                and f",kind:{kind}," in values[f"request_{index}"]
            )
            order = values[f"{key}_field_order"].split(",")
            values[f"{key}_field_order"] = ",".join([*order[:-2], *order[:-3:-1]])
            return report, artifacts, samples

        with patch.object(catalog_candidate, "read_capture", changed):
            row, _ = catalog_candidate.plan(report)
        return row

    def test_follow_up_that_also_arrived_on_http2_is_not_unresolved(self):
        report = REPORT.parents[2] / "157.0.8103.78/release-macos-arm64/report.json"
        row, _ = catalog_candidate.plan(report)
        # The probe reports the layer as it saw it: one sample has a request
        # the others lack.
        self.assertEqual(row["observations"]["http2_requests"], "unstable")
        self.assertEqual(row["http2_follow_up_samples"], [2])
        self.assertNotIn("http2_requests", row["unresolved"])
        self.assertTrue(catalog_candidate.eligible(row))

    def test_http2_follow_up_with_other_fields_than_http3_stays_unresolved(self):
        row = self.plan_with_changed_http2_request("next")
        self.assertEqual(row["unresolved"]["http2_requests"], "unstable")
        self.assertNotIn("http2_follow_up_samples", row)
        self.assertFalse(catalog_candidate.eligible(row))

    def test_other_http2_request_difference_stays_unresolved(self):
        row = self.plan_with_changed_http2_request("fetch")
        self.assertEqual(row["unresolved"]["http2_requests"], "unstable")
        self.assertNotIn("http2_follow_up_samples", row)
        self.assertFalse(catalog_candidate.eligible(row))

    def test_capture_without_an_http2_follow_up_names_no_samples(self):
        row, _ = catalog_candidate.plan(WINDOWS_REPORT)
        self.assertEqual(row["observations"]["http2_requests"], "match")
        self.assertNotIn("http2_follow_up_samples", row)

    def test_pinned_capture_stages_one_byte_identical_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with self.subTest(replay="original evidence"):
                row, samples = catalog_candidate.plan(REPORT)
                self.assertTrue(catalog_candidate.eligible(row))
                self.assertEqual(row["build"], "158.0.8127.37")
                self.assertEqual(len(samples), 3)
            shutil.copytree(
                ROOT / catalog_candidate.CATALOG, work / catalog_candidate.CATALOG
            )
            # Exercise new staging even once this evidence's profile is in the catalog.
            prefix = f"chrome_macos_{row['evidence_key'][:12]}"
            for filename, collection, entry in (
                ("profiles.json", "profiles", row["id"]),
                ("client-hints-components.json", "components", f"{prefix}_hints"),
                ("request-templates.json", "templates", f"{prefix}_navigation"),
            ):
                path = work / catalog_candidate.CATALOG / filename
                doc = json.loads(path.read_bytes())
                doc[collection] = [
                    item for item in doc[collection] if item["id"] != entry
                ]
                catalog_candidate.write_json(path, doc)
            shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
            with patch.object(
                catalog_candidate, "CATALOG", work / catalog_candidate.CATALOG
            ):
                row, samples = catalog_candidate.plan(REPORT)
            previous = Path.cwd()
            try:
                os.chdir(work)
                catalog_candidate.stage(row, samples, REPORT)
                first = {
                    path: path.read_bytes()
                    for path in work.rglob("*")
                    if path.is_file()
                }
                catalog_candidate.stage(row, samples, REPORT)
                self.assertEqual(
                    first,
                    {
                        path: path.read_bytes()
                        for path in work.rglob("*")
                        if path.is_file()
                    },
                )
                entries = json.loads(
                    (catalog_candidate.CATALOG / "profiles.json").read_bytes()
                )["profiles"]
                self.assertEqual(sum(item["id"] == row["id"] for item in entries), 1)
            finally:
                os.chdir(previous)

    def test_published_macos_candidates_replan_and_restage_identically(self):
        for key in PUBLISHED_MACOS:
            with self.subTest(evidence=key):
                receipt = (RETAINED / key / "candidate.json").read_bytes()
                staged = restage(self, RETAINED / key / "report.json", "macos")
                # The receipt is the plan as the workflow printed it.
                self.assertEqual(
                    json.dumps(staged.row, indent=2) + "\n", receipt.decode()
                )
                self.assertEqual(staged.added, staged.committed)
                self.assertEqual(
                    [len(items) for items in staged.added.values()], [1, 1, 1]
                )
                self.assertEqual(
                    staged.changelog,
                    changelog_with(
                        f"- Add the observed Chrome {staged.row['build']} "
                        "macOS arm64 navigation recipe."
                    ),
                )
                self.assertEqual(staged.evidence["candidate.json"], receipt)

    def test_hosted_windows_capture_replans_and_restages_identically(self):
        receipt = (RETAINED / PUBLISHED_WINDOWS / "candidate.json").read_bytes()
        for report in (RETAINED / PUBLISHED_WINDOWS / "report.json", WINDOWS_REPORT):
            with self.subTest(report=report.parent.name):
                staged = restage(self, report, "windows")
                # The receipt is the plan as the planner printed it.
                self.assertEqual(
                    json.dumps(staged.row, indent=2) + "\n", receipt.decode()
                )
                self.assertEqual(staged.added, staged.committed)
                self.assertEqual(
                    [len(items) for items in staged.added.values()], [1, 1, 1]
                )
                self.assertEqual(staged.evidence["candidate.json"], receipt)
                for path in ("matrix.json", "samples/snapshot-1.txt"):
                    self.assertEqual(
                        staged.evidence[path], (report.parent / path).read_bytes()
                    )

    def test_retained_windows_report_verifies_the_landed_row(self):
        row, samples = catalog_candidate.plan(WINDOWS_REPORT)
        self.assertEqual(
            (row["id"], row["selector"], row["action"]),
            (
                "chrome/159.0.8154.59/windows-server-2025-26100/r1",
                "chrome-159-windows",
                "verify",
            ),
        )
        # What the installed library sent for the landed row.
        emitted = probe.read_fields(
            (RETAINED / PUBLISHED_WINDOWS / "peer-snapshot.txt").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(emitted["client_version"], "chrome-159-windows")
        differences = verify_catalog_candidate.compare(emitted, samples)
        self.assertFalse(any(differences.values()), differences)

    def test_hosted_windows_capture_plans_a_new_row(self):
        row = restage(self, WINDOWS_REPORT, "windows").row
        self.assertEqual(
            {
                name: row.get(name)
                for name in (
                    "id",
                    "selector",
                    "action",
                    "platform_release",
                    "build",
                    "variant",
                    "changed",
                    "reused",
                )
            },
            {
                "id": "chrome/159.0.8154.59/windows-server-2025-26100/r1",
                "selector": "chrome-159-windows",
                "action": "add",
                "platform_release": "windows-server-2025-26100",
                "build": "159.0.8154.59",
                "variant": None,
                "changed": ["build", "client_hints", "navigation template"],
                "reused": [
                    "TcpTls",
                    "Http2",
                    "QuicTls",
                    "QuicTransport",
                    "Http3",
                    "Http3Request",
                ],
            },
        )
        self.assertTrue(catalog_candidate.eligible(row))
        self.assertEqual(row["evidence_key"], PUBLISHED_WINDOWS)
        self.assertEqual(row["source"]["run_id"], "52077181098")
        self.assertEqual(
            [item["path"] for item in row["artifacts"]],
            [
                "report.json",
                "matrix.json",
                "matrix-work/logs/snapshot-chrome.1.log",
                "samples/snapshot-1.txt",
                "samples/snapshot-2.txt",
                "samples/snapshot-3.txt",
            ],
        )

    def test_hosted_windows_capture_stages_a_windows_row(self):
        staged = restage(self, WINDOWS_REPORT, "windows")
        row, evidence = staged.row, staged.evidence
        digest = row["evidence_key"][:12]
        (profile,) = staged.added["profiles"]
        (hints,) = staged.added["components"]
        (template,) = staged.added["templates"]
        declared = {
            item["selector"]: item
            for item in read_catalog(ROOT / catalog_candidate.CATALOG)["profiles"]
        }
        self.assertEqual(profile["id"], row["id"])
        self.assertEqual(profile["selector"], "chrome-159-windows")
        self.assertEqual(profile["target"], "ChromeWindows159")
        self.assertNotIn("variant", profile)
        # Follow the hosted Edge row: name the runner's own Windows release.
        self.assertEqual(
            profile["metadata"],
            {
                **declared["edge-157-windows"]["metadata"],
                "browser": "Chrome",
                "identity": {
                    **declared["edge-157-windows"]["metadata"]["identity"],
                    "build": "159.0.8154.59",
                },
            },
        )
        self.assertEqual(
            profile["templates"], {"Navigation": f"chrome_windows_{digest}_navigation"}
        )
        self.assertEqual(
            profile["composition"],
            {
                **declared["chrome-158-windows"]["composition"],
                "ClientHints": f"chrome_windows_{digest}_hints",
            },
        )
        self.assertEqual(
            [item["layer"] for item in profile["layers"]],
            [item["layer"] for item in declared["chrome-158-windows"]["layers"]],
        )
        retained = f"fixtures/snapshots/catalog/{row['evidence_key']}/samples"
        for layer in profile["layers"]:
            self.assertEqual(
                [item["location"] for item in layer["references"][:3]],
                [f"{retained}/snapshot-{index}.txt" for index in (1, 2, 3)],
            )
        self.assertEqual(hints["id"], f"chrome_windows_{digest}_hints")
        self.assertEqual(hints["base"], "chrome_windows_156_client_hints")
        platform_hint = next(
            item
            for item in hints["values"]["hints"]
            if item["name"] == "sec-ch-ua-platform"
        )
        self.assertEqual(platform_hint["value"]["value"], '"Windows"')
        self.assertEqual(template["id"], f"chrome_windows_{digest}_navigation")
        self.assertEqual(template["base"], "chrome_windows_156_navigation")
        for name in ("http1_fields", "http2_fields", "http3_fields"):
            self.assertEqual(
                [
                    field["value"]
                    for field in template["values"][name]
                    if field.get("name", "").lower() == "user-agent"
                ],
                [
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
                ],
            )
        self.assertEqual(
            staged.changelog,
            changelog_with(
                "- Add the observed Chrome 159.0.8154.59 Windows x64 navigation recipe."
            ),
        )
        # The Windows runner wrote CRLF in its manifest and logs.
        for path in ("matrix.json", "samples/snapshot-1.txt"):
            self.assertEqual(
                evidence[path], (WINDOWS_REPORT.parent / path).read_bytes()
            )
        self.assertIn(b"\r\n", evidence["matrix.json"])

    def test_staged_windows_row_has_the_shape_of_the_authored_one(self):
        staged = restage(self, WINDOWS_REPORT, "windows").added
        declared = read_catalog(ROOT / catalog_candidate.CATALOG)
        authored = next(
            item
            for item in declared["templates"]
            if item["id"] == "chrome_windows_158_navigation"
        )
        # Chrome 158 for Windows was authored by hand and verified. A staged
        # row differs from it in the reduced User-Agent version alone.
        self.assertEqual(
            json.dumps(staged["templates"][0]["values"]),
            json.dumps(authored["values"]).replace(
                "Chrome/158.0.0.0", "Chrome/159.0.0.0"
            ),
        )
        authored = next(
            item
            for item in declared["components"]
            if item["id"] == "chrome_windows_158_client_hints"
        )
        self.assertEqual(
            [
                (item["name"], item["delivery"], item["value"]["kind"])
                for item in staged["components"][0]["values"]["hints"]
            ],
            [
                (item["name"], item["delivery"], item["value"]["kind"])
                for item in authored["values"]["hints"]
            ],
        )

    def test_verifier_tells_a_windows_capture_from_the_macos_recipe(self):
        _, samples = catalog_candidate.plan(WINDOWS_REPORT)
        compare = verify_catalog_candidate.compare
        for sample in samples:
            self.assertFalse(any(compare(sample.values, samples).values()))
        # What the installed library sent for the same build's macOS row.
        emitted = probe.read_fields(
            (RETAINED / PUBLISHED_MACOS[0] / "peer-snapshot.txt").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(emitted["client_version"], "chrome-159-macos")
        differences = compare(emitted, samples)
        for layer in catalog_candidate.STARTUP:
            self.assertEqual(differences[layer], [], layer)
        changed = set()
        for label in ("h2_start_fields", "h3_next_fields", "h1_plain_fields"):
            (difference,) = differences[label]
            self.assertEqual(
                [name for name, _ in difference["expected"]],
                [name for name, _ in difference["actual"]],
            )
            changed |= {
                expected[0].lower()
                for expected, actual in zip(
                    difference["expected"], difference["actual"], strict=True
                )
                if expected != actual
            }
        # A staged Windows row takes exactly these values from its capture.
        self.assertEqual(
            changed,
            {
                "user-agent",
                "sec-ch-ua-arch",
                "sec-ch-ua-platform",
                "sec-ch-ua-platform-version",
            },
        )

    def test_windows_candidate_requires_headed_samples(self):
        read_capture = catalog_candidate.read_capture

        def headless(path):
            report, artifacts, samples = read_capture(path)
            samples[1].values["launch_mode"] = "headless"
            return report, artifacts, samples

        with (
            patch.object(catalog_candidate, "read_capture", headless),
            self.assertRaisesRegex(ValueError, "single headed Windows x64 row"),
        ):
            catalog_candidate.plan(WINDOWS_REPORT)

    def test_windows_release_follows_the_recorded_operating_system(self):
        release = catalog_candidate.PLATFORMS["windows-x64"].release
        for label, expected in (
            (
                "Microsoft Windows Server 2025 Datacenter 10.0.26100.34034 x64",
                "windows-server-2025-26100",
            ),
            ("Microsoft Windows 11 Pro 10.0.26200.9711 x64", "windows-11-26200"),
            ("Windows 11 25H2 10.0.26200.9711 x64", "windows-11-26200"),
            ("Windows 11 Home 10.0.26200 x64", "windows-11-26200"),
            # An unrecognised label is never relabelled as a known release.
            ("Microsoft Windows Server 2025 Datacenter 10.0.26100.34034 arm64", None),
            ("Windows 10.0.26100 x64", None),
            ("macOS 26.7.3 arm64", None),
        ):
            with self.subTest(label=label):
                self.assertEqual(release(label), expected)
        self.assertEqual(
            catalog_candidate.PLATFORMS["macos-arm64"].release("macOS 26.7.3 arm64"),
            "macos-26.7.3-arm64",
        )

    def test_linux_capture_of_the_cataloged_build_verifies_its_row(self):
        report = linux_capture(self)
        row, samples = catalog_candidate.plan(report)
        self.assertEqual(
            {name: row.get(name) for name in ("id", "selector", "action", "variant")},
            {
                # The row was authored from Debian captures of the same build.
                "id": "chrome/158.0.8127.88/debian-12-docker/r1",
                "selector": "chrome-158-linux",
                "action": "verify",
                "variant": None,
            },
        )
        self.assertEqual((row["changed"], row["reused"]), ([], []))
        self.assertEqual(set(row["observations"].values()), {"match"})
        provenance = json.loads((LINUX_SAMPLES / "provenance.json").read_bytes())
        # The Chrome binary identifies the browser, not the launcher script.
        self.assertEqual(row["browser_sha256"], provenance["browser_binary_sha256"])
        self.assertNotEqual(
            row["browser_sha256"], provenance["browser_launcher_sha256"]
        )
        before = read_catalog(ROOT / catalog_candidate.CATALOG)
        catalog_candidate.stage(row, samples, report)
        self.assertEqual(read_catalog(ROOT / catalog_candidate.CATALOG), before)

    def test_hosted_linux_capture_replans_and_restages_identically(self):
        receipt = (RETAINED / PUBLISHED_LINUX / "candidate.json").read_bytes()
        for report in (RETAINED / PUBLISHED_LINUX / "report.json", LINUX_REPORT):
            with self.subTest(report=report.parent.name):
                staged = restage(self, report, "linux")
                # The receipt is the plan as the hosted workflow printed it.
                self.assertEqual(
                    json.dumps(staged.row, indent=2) + "\n", receipt.decode()
                )
                self.assertEqual(staged.added, staged.committed)
                self.assertEqual(
                    [len(items) for items in staged.added.values()], [1, 1, 1]
                )
                self.assertEqual(
                    staged.changelog,
                    changelog_with(
                        "- Add the observed Chrome 159.0.8154.112 Linux x86_64 "
                        "navigation recipe."
                    ),
                )
                self.assertEqual(staged.evidence["candidate.json"], receipt)
                for path in ("matrix.json", "samples/snapshot-1.txt"):
                    self.assertEqual(
                        staged.evidence[path], (report.parent / path).read_bytes()
                    )

    def test_hosted_linux_capture_plans_a_new_row(self):
        row = restage(self, LINUX_REPORT, "linux").row
        self.assertEqual(
            {
                name: row.get(name)
                for name in (
                    "id",
                    "selector",
                    "action",
                    "platform_release",
                    "build",
                    "variant",
                    "changed",
                    "reused",
                    "http2_follow_up_samples",
                )
            },
            {
                "id": "chrome/159.0.8154.112/ubuntu-24.04.5/r1",
                "selector": "chrome-159-linux",
                "action": "add",
                "platform_release": "ubuntu-24.04.5",
                "build": "159.0.8154.112",
                "variant": None,
                "changed": ["build", "client_hints", "navigation template"],
                "reused": [
                    "TcpTls",
                    "Http2",
                    "QuicTls",
                    "QuicTransport",
                    "Http3",
                    "Http3Request",
                ],
                "http2_follow_up_samples": None,
            },
        )
        self.assertTrue(catalog_candidate.eligible(row))
        self.assertEqual(row["evidence_key"], PUBLISHED_LINUX)
        self.assertEqual(row["source"]["run_id"], "52698548671")
        provenance = json.loads((LINUX_REPORT.parent / "provenance.json").read_bytes())
        # The job installed this build from Google's package and recorded it.
        self.assertEqual(provenance["package_version"], "159.0.8154.112-1")
        self.assertEqual(provenance["browser_build"], row["build"])
        # The Chrome binary identifies the browser, not the launcher script.
        self.assertEqual(row["browser_sha256"], provenance["browser_binary_sha256"])
        self.assertNotEqual(
            row["browser_sha256"], provenance["browser_launcher_sha256"]
        )
        self.assertEqual(
            [item["path"] for item in row["artifacts"]],
            [
                "report.json",
                "matrix.json",
                "m/logs/snapshot-chrome.1.log",
                "samples/snapshot-1.txt",
                "samples/snapshot-2.txt",
                "samples/snapshot-3.txt",
            ],
        )

    def test_hosted_linux_capture_stages_a_row_shaped_like_the_authored_one(self):
        staged = restage(self, LINUX_REPORT, "linux")
        digest = staged.row["evidence_key"][:12]
        (profile,) = staged.added["profiles"]
        (hints,) = staged.added["components"]
        (template,) = staged.added["templates"]
        declared = read_catalog(ROOT / catalog_candidate.CATALOG)
        authored = next(
            item
            for item in declared["profiles"]
            if item["selector"] == "chrome-158-linux"
        )
        self.assertEqual(profile["selector"], "chrome-159-linux")
        self.assertEqual(profile["target"], "ChromeLinux159")
        self.assertNotIn("variant", profile)
        self.assertEqual(
            profile["metadata"],
            {
                **authored["metadata"],
                "identity": {
                    **authored["metadata"]["identity"],
                    "build": "159.0.8154.112",
                    "platform_release": "ubuntu-24.04.5",
                },
            },
        )
        self.assertEqual(
            profile["templates"], {"Navigation": f"chrome_linux_{digest}_navigation"}
        )
        self.assertEqual(
            profile["composition"],
            {**authored["composition"], "ClientHints": f"chrome_linux_{digest}_hints"},
        )
        self.assertEqual(
            [item["layer"] for item in profile["layers"]],
            [item["layer"] for item in authored["layers"]],
        )
        retained = f"fixtures/snapshots/catalog/{PUBLISHED_LINUX}/samples"
        for layer in profile["layers"]:
            self.assertEqual(
                [item["location"] for item in layer["references"][:3]],
                [f"{retained}/snapshot-{index}.txt" for index in (1, 2, 3)],
            )
        # Chrome 158 for Linux was authored by hand and verified. The staged
        # row differs from it in the version alone.
        written = {
            collection: next(
                item for item in declared[collection] if item["id"] == identifier
            )
            for collection, identifier in (
                ("components", "chrome_linux_158_client_hints"),
                ("templates", "chrome_linux_158_navigation"),
            )
        }
        self.assertEqual(hints["base"], written["components"]["base"])
        # The brand list is reordered for each major version, so compare the
        # hints by name and delivery, and the values that carry no brand.
        self.assertEqual(
            [
                (item["name"], item["delivery"], item["value"]["kind"])
                for item in hints["values"]["hints"]
            ],
            [
                (item["name"], item["delivery"], item["value"]["kind"])
                for item in written["components"]["values"]["hints"]
            ],
        )
        values = {
            item["name"]: item["value"]["value"] for item in hints["values"]["hints"]
        }
        self.assertEqual(values["sec-ch-ua-platform"], '"Linux"')
        self.assertEqual(values["sec-ch-ua-full-version"], '"159.0.8154.112"')
        self.assertIn('"Google Chrome";v="159"', values["sec-ch-ua"])
        self.assertEqual(template["base"], written["templates"]["base"])
        self.assertEqual(
            json.dumps(template["values"]),
            json.dumps(written["templates"]["values"]).replace(
                "Chrome/158.0.0.0", "Chrome/159.0.0.0"
            ),
        )

    def test_hosted_linux_follow_up_on_http2_plans_the_same_row(self):
        row = restage(self, LINUX_FOLLOW_UP_REPORT, "linux").row
        self.assertEqual(row["id"], "chrome/159.0.8154.112/ubuntu-24.04.5/r1")
        self.assertEqual((row["action"], row["selector"]), ("add", "chrome-159-linux"))
        self.assertEqual(row["source"]["run_id"], "52698567682")
        self.assertEqual(row["observations"]["http2_requests"], "unstable")
        self.assertEqual(row["http2_follow_up_samples"], [3])
        self.assertTrue(catalog_candidate.eligible(row))
        published = json.loads(
            (RETAINED / PUBLISHED_LINUX / "candidate.json").read_bytes()
        )
        self.assertEqual(row["browser_sha256"], published["browser_sha256"])
        self.assertEqual(row["reused"], published["reused"])

    def test_landed_linux_row_matches_the_follow_up_seen_on_http2(self):
        _, samples = catalog_candidate.plan(LINUX_FOLLOW_UP_REPORT)
        # What the installed library sent for the landed row. The capture that
        # row came from has no HTTP/2 follow-up to compare with; this one has.
        emitted = probe.read_fields(
            (RETAINED / PUBLISHED_LINUX / "peer-snapshot.txt").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(emitted["client_version"], "chrome-159-linux")
        differences = verify_catalog_candidate.compare(emitted, samples)
        self.assertIn("h2_next_fields", differences)
        self.assertFalse(any(differences.values()), differences)

    def test_linux_candidate_requires_headed_samples(self):
        read_capture = catalog_candidate.read_capture

        def headless(path):
            report, artifacts, samples = read_capture(path)
            samples[1].values["launch_mode"] = "headless"
            return report, artifacts, samples

        with (
            patch.object(catalog_candidate, "read_capture", headless),
            self.assertRaisesRegex(ValueError, "single headed Linux x86_64 row"),
        ):
            catalog_candidate.plan(LINUX_REPORT)

    def test_linux_release_follows_the_recorded_operating_system(self):
        release = catalog_candidate.PLATFORMS["linux-x64"].release
        recorded = json.loads((LINUX_SAMPLES / "provenance.json").read_bytes())
        self.assertEqual(release(recorded["operating_system"]), "ubuntu-24.04.5")
        for label, expected in (
            ("Ubuntu 24.04.5 LTS x86_64", "ubuntu-24.04.5"),
            ("Ubuntu 26.04 LTS x86_64", "ubuntu-26.04"),
            # An unrecognised label is never relabelled as a known release.
            ("Ubuntu 24.04.5 LTS aarch64", None),
            ("Ubuntu 25.10 x86_64", None),
            ("Debian GNU/Linux 12 (bookworm) x86_64", None),
            ("Linux 6.11.0-1018-azure x86_64", None),
        ):
            with self.subTest(label=label):
                self.assertEqual(release(label), expected)

    def test_base_row_composes_the_reusable_components_of_the_baseline_build(self):
        profiles = {
            item["selector"]: item
            for item in read_catalog(ROOT / catalog_candidate.CATALOG)["profiles"]
        }
        for target in catalog_candidate.TARGETS.values():
            platform = target.platform
            with self.subTest(browser=target.browser.key, platform=platform.key):
                build = json.loads(target.baseline.read_bytes())["browser_build"]
                # A family baseline for Linux or macOS pins the browser's
                # Windows samples, and its base row is that build's Windows
                # row.
                base = profiles[target.base_selector]
                (pinned,) = (
                    item
                    for item in profiles.values()
                    if item["metadata"]["browser"] == target.browser.name
                    and item["metadata"]["platform"] == base["metadata"]["platform"]
                    and item["metadata"]["identity"].get("architecture")
                    == base["metadata"]["identity"].get("architecture")
                    and item["metadata"]["identity"].get("build") == build
                )
                for layer in catalog_candidate.REUSE:
                    self.assertIsNotNone(base["composition"][layer], layer)
                    self.assertEqual(
                        base["composition"][layer], pinned["composition"][layer], layer
                    )

    def test_matching_receipt_reuses_existing_draft_without_writing(self):
        key = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            catalog_candidate.write_json(
                path / "plan.json",
                {"evidence_key": key, "id": "chrome/test/r1", "action": "add"},
            )
            catalog_candidate.write_json(
                path / "verification.json",
                {
                    "status": "match",
                    "candidate_id": "chrome/test/r1",
                    "evidence_key": key,
                },
            )
            url = "https://github.com/bywayhq/phantom/pull/123"
            with patch.object(publish_catalog_candidate, "run") as run:
                run.return_value = json.dumps(
                    [{"url": url, "isCrossRepository": False}]
                )
                self.assertEqual(
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom"),
                    url,
                )
                run.assert_called_once_with(
                    "gh",
                    "pr",
                    "list",
                    "--repo",
                    "bywayhq/phantom",
                    "--state",
                    "all",
                    "--head",
                    f"automation/catalog/{key}",
                    "--limit",
                    "5",
                    "--json",
                    "url,isCrossRepository",
                )
            catalog_candidate.write_json(
                path / "verification.json",
                {
                    "status": "different",
                    "candidate_id": "chrome/test/r1",
                    "evidence_key": key,
                },
            )
            with patch.object(publish_catalog_candidate, "run") as run:
                with self.assertRaisesRegex(ValueError, "comparison"):
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom")
                run.assert_not_called()

            plan, _ = catalog_candidate.document(path / "plan.json")
            plan["action"] = "verify"
            catalog_candidate.write_json(path / "plan.json", plan)
            verification, _ = catalog_candidate.document(path / "verification.json")
            verification["status"] = "match"
            catalog_candidate.write_json(path / "verification.json", verification)
            with patch.object(publish_catalog_candidate, "run") as run:
                with self.assertRaisesRegex(ValueError, "new catalog row"):
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom")
                run.assert_not_called()

    def test_publication_rejects_a_changed_resolved_profile(self):
        key = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / "verification"
            output.mkdir()
            plan = {"evidence_key": key, "id": "chrome/test/r1", "action": "add"}
            catalog_candidate.write_json(output / "plan.json", plan)
            catalog_candidate.write_json(
                work / "fixtures" / "snapshots" / "catalog" / key / "candidate.json",
                plan,
            )
            (output / "peer-snapshot.txt").write_bytes(b"")
            (output / "resolved-profile.json").write_bytes(b"changed")
            empty_sha256 = (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
            catalog_candidate.write_json(
                output / "verification.json",
                {
                    "status": "match",
                    "candidate_id": plan["id"],
                    "evidence_key": key,
                    "peer_snapshot": {"sha256": empty_sha256},
                    "resolved_profile": {"sha256": empty_sha256},
                },
            )
            previous = Path.cwd()
            try:
                os.chdir(work)
                with (
                    patch.object(publish_catalog_candidate, "run", return_value="[]"),
                    self.assertRaisesRegex(ValueError, "resolved-profile.json"),
                ):
                    publish_catalog_candidate.publish(output, "main", "bywayhq/phantom")
            finally:
                os.chdir(previous)

    def test_new_draft_links_to_evidence_at_the_pushed_commit(self):
        key = "a" * 64
        commit = "b" * 40
        url = "https://github.com/bywayhq/phantom/pull/123"
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / "verification"
            retained = work / publish_catalog_candidate.FIXTURES / key
            plan = {
                "evidence_key": key,
                "id": "chrome/test/r1",
                "action": "add",
                "build": "158.0.8127.88",
                "selector": "chrome-158-0-8127-88-macos",
                "changed": ["build"],
                "reused": ["TcpTls"],
                "source": {"run_id": "123"},
            }
            catalog_candidate.write_json(output / "plan.json", plan)
            catalog_candidate.write_json(retained / "candidate.json", plan)
            for filename in ("peer-snapshot.txt", "resolved-profile.json"):
                (output / filename).write_bytes(b"evidence")
            artifact = {"sha256": hashlib.sha256(b"evidence").hexdigest()}
            catalog_candidate.write_json(
                output / "verification.json",
                {
                    "status": "match",
                    "candidate_id": plan["id"],
                    "evidence_key": key,
                    "peer_snapshot": artifact,
                    "resolved_profile": artifact,
                },
            )
            previous = Path.cwd()
            try:
                os.chdir(work)
                responses = ["[]", "", "", "", "", commit, "[]", url]
                with patch.object(
                    publish_catalog_candidate, "run", side_effect=responses
                ):
                    result = publish_catalog_candidate.publish(
                        output, "main", "bywayhq/phantom"
                    )
            finally:
                os.chdir(previous)
            self.assertEqual(result, url)
            body = (output / "draft.md").read_text(encoding="utf-8")
            evidence = (
                f"https://github.com/bywayhq/phantom/blob/{commit}/"
                f"{publish_catalog_candidate.FIXTURES.as_posix()}/{key}"
            )
            for filename in (
                "README.md",
                "report.json",
                "verification.json",
                "resolved-profile.json",
            ):
                self.assertIn(f"]({evidence}/{filename})", body)
            guide_path = retained / "README.md"
            self.assertNotIn(b"\r\n", guide_path.read_bytes())
            guide = guide_path.read_text(encoding="utf-8")
            self.assertIn("https://github.com/bywayhq/phantom/actions/runs/123", guide)
            self.assertIn("python -m scripts.dev.verify_catalog_candidate", guide)

    def test_draft_names_the_captured_platform(self):
        key = "a" * 64
        for selector, platform, short, name in (
            ("chrome-158-0-8127-88-macos", "macOS arm64", "macOS", "Chrome"),
            ("chrome-159-windows", "Windows x64", "Windows", "Chrome"),
            ("chrome-159-linux", "Linux x86_64", "Linux", "Chrome"),
            ("edge-158-windows", "Windows x64", "Windows", "Edge"),
            ("brave-158-windows", "Windows x64", "Windows", "Brave"),
            ("opera-158-windows", "Windows x64", "Windows", "Opera"),
        ):
            with self.subTest(selector=selector), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                output = work / "verification"
                retained = work / publish_catalog_candidate.FIXTURES / key
                plan = {
                    "evidence_key": key,
                    "id": "chrome/test/r1",
                    "action": "add",
                    "build": "158.0.8127.88",
                    "selector": selector,
                    "changed": ["build"],
                    "reused": ["TcpTls"],
                    "source": {"run_id": "123"},
                }
                catalog_candidate.write_json(output / "plan.json", plan)
                catalog_candidate.write_json(retained / "candidate.json", plan)
                for filename in ("peer-snapshot.txt", "resolved-profile.json"):
                    (output / filename).write_bytes(b"evidence")
                artifact = {"sha256": hashlib.sha256(b"evidence").hexdigest()}
                catalog_candidate.write_json(
                    output / "verification.json",
                    {
                        "status": "match",
                        "candidate_id": plan["id"],
                        "evidence_key": key,
                        "peer_snapshot": artifact,
                        "resolved_profile": artifact,
                    },
                )
                previous = Path.cwd()
                try:
                    os.chdir(work)
                    responses = ["[]", "", "", "", "", "b" * 40, "[]", "url"]
                    with patch.object(
                        publish_catalog_candidate, "run", side_effect=responses
                    ) as run:
                        publish_catalog_candidate.publish(
                            output, "main", "bywayhq/phantom"
                        )
                finally:
                    os.chdir(previous)
                commands = [call.args for call in run.call_args_list]
                self.assertEqual(
                    commands[3][-1],
                    f"feat(profile): add observed {name} 158.0.8127.88 for {short}",
                )
                self.assertEqual(
                    commands[-1][-1],
                    f"feat(profile): add {name} 158.0.8127.88 for {platform}",
                )
                guide = (retained / "README.md").read_text(encoding="utf-8")
                self.assertEqual(
                    guide.splitlines()[0], f"# {name} 158.0.8127.88 on {platform}"
                )

    def test_only_a_planned_selector_names_a_draft_platform(self):
        platform = catalog_candidate.selector_platform
        self.assertEqual(platform("chrome-159-macos").key, "macos-arm64")
        self.assertEqual(platform("chrome-158-0-8127-88-macos").key, "macos-arm64")
        self.assertEqual(platform("chrome-159-windows").key, "windows-x64")
        self.assertEqual(platform("edge-159-macos").key, "macos-arm64")
        self.assertEqual(platform("opera-143-linux").key, "linux-x64")
        self.assertEqual(platform("chrome-159-linux").key, "linux-x64")
        self.assertEqual(platform("chrome-158-0-8127-88-linux").key, "linux-x64")
        self.assertEqual(platform("firefox-163-windows").key, "windows-x64")
        for selector in (
            "chrome-159-linux-arm64",
            "chrome-156-macos-intel",
            # No baseline pins these browsers on these platforms.
            "edge-157-macos-intel",
            "opera-102-android",
            "firefox-156-android",
        ):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                platform(selector)

    def test_a_planned_selector_names_its_browser(self):
        target = catalog_candidate.selector_target
        for selector, browser in (
            ("chrome-159-windows", "chrome"),
            ("edge-159-windows", "edge"),
            ("brave-159-1-101-68-windows", "brave"),
            ("opera-142-windows", "opera"),
        ):
            with self.subTest(selector=selector):
                self.assertEqual(target(selector).browser.key, browser)
                self.assertEqual(target(selector).platform.key, "windows-x64")

    def test_family_capture_of_the_cataloged_build_verifies_its_row(self):
        before = read_catalog(ROOT / catalog_candidate.CATALOG)
        for browser, (_, selector) in FAMILY.items():
            with self.subTest(browser=browser):
                report = family_capture(self, browser)
                row, samples = catalog_candidate.plan(report)
                self.assertEqual((row["action"], row["selector"]), ("verify", selector))
                self.assertTrue(row["id"].startswith(f"{browser}/"))
                self.assertEqual((row["changed"], row["reused"]), ([], []))
                self.assertEqual(set(row["observations"].values()), {"match"})
                catalog_candidate.stage(row, samples, report)
                self.assertEqual(read_catalog(ROOT / catalog_candidate.CATALOG), before)

    def test_family_capture_restages_the_row_a_person_authored(self):
        declared = read_catalog(ROOT / catalog_candidate.CATALOG)
        for browser, (_, selector) in FAMILY.items():
            with self.subTest(browser=browser):
                authored = next(
                    item
                    for item in declared["profiles"]
                    if item["selector"] == selector
                )
                report = family_capture(self, browser)
                profiles = [
                    item for item in declared["profiles"] if item is not authored
                ]
                with tempfile.TemporaryDirectory() as directory:
                    work = Path(directory)
                    catalog = work / catalog_candidate.CATALOG
                    shutil.copytree(ROOT / catalog_candidate.CATALOG, catalog)
                    shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
                    catalog_candidate.write_json(
                        catalog / "profiles.json", {"schema": 2, "profiles": profiles}
                    )
                    with patch.object(catalog_candidate, "CATALOG", catalog):
                        row, samples = catalog_candidate.plan(report)
                    self.assertEqual(
                        (row["action"], row["selector"]), ("add", selector)
                    )
                    self.assertEqual(
                        row["reused"], list(catalog_candidate.REUSE), row["unresolved"]
                    )
                    # The planner holds back a new row whose build is the
                    # baseline's own. Nothing else is unresolved, so lift
                    # that here to stage the row beside the authored one.
                    self.assertEqual(row["unresolved"].pop("browser_version"), "match")
                    self.assertTrue(catalog_candidate.eligible(row))
                    # The planner takes its base from the authored row, so
                    # put that row back under another selector to stage.
                    base = {**authored, "id": "base/r1", "selector": "base-row"}
                    base["target"] = "BaseRow"
                    catalog_candidate.write_json(
                        catalog / "profiles.json",
                        {"schema": 2, "profiles": [*profiles, base]},
                    )
                    previous = Path.cwd()
                    try:
                        os.chdir(work)
                        with patch.dict(
                            catalog_candidate.BASE_SELECTORS,
                            {(browser, "windows-x64"): "base-row"},
                        ):
                            catalog_candidate.stage(row, samples, report)
                    finally:
                        os.chdir(previous)
                    staged = read_catalog(catalog)
                    notes = (work / "CHANGELOG.md").read_text(encoding="utf-8")
                digest = row["evidence_key"][:12]
                prefix = f"{browser}_windows_{digest}"
                profile = staged["profiles"][-1]
                hints = staged["components"][-1]
                template = staged["templates"][-1]
                self.assertEqual(profile["selector"], selector)
                self.assertEqual(profile["target"], authored["target"])
                self.assertEqual(
                    profile["metadata"],
                    {
                        **authored["metadata"],
                        "identity": {
                            **authored["metadata"]["identity"],
                            # A hosted runner is Windows Server 2025.
                            "platform_release": "windows-server-2025-26100",
                        },
                    },
                )
                self.assertEqual(
                    profile["composition"],
                    {**authored["composition"], "ClientHints": f"{prefix}_hints"},
                )
                self.assertEqual(
                    profile["templates"], {"Navigation": f"{prefix}_navigation"}
                )
                self.assertEqual(
                    (hints["id"], template["id"]),
                    tuple(f"{prefix}_{name}" for name in ("hints", "navigation")),
                )
                written = {
                    collection: next(
                        item
                        for item in declared[collection]
                        if item["id"] == identifier
                    )
                    for collection, identifier in (
                        ("components", authored["composition"]["ClientHints"]),
                        ("templates", authored["templates"]["Navigation"]),
                    )
                }
                # The capture gives the hints and the template a person wrote
                # for this build, with the browser's own brand.
                self.assertEqual(
                    hints["values"]["hints"], written["components"]["values"]["hints"]
                )
                brand = catalog_candidate.BROWSERS[browser].brand
                self.assertIn(
                    f'"{brand}";v="', hints["values"]["hints"][0]["value"]["value"]
                )
                self.assertEqual(template["values"], written["templates"]["values"])
                name = catalog_candidate.BROWSERS[browser].name
                self.assertIn(
                    f"- Add the observed {name} {row['build']} Windows x64 "
                    "navigation recipe.",
                    notes,
                )

    def test_hosted_family_captures_replan_and_restage_identically(self):
        declared = read_catalog(ROOT / catalog_candidate.CATALOG)
        selectors = {item["selector"]: item for item in declared["profiles"]}
        for browser, path, key, selector, brands in LANDED_FAMILY:
            slug = selector.rsplit("-", 1)[1]
            platform = path.split("/")[2]
            receipt = (RETAINED / key / "candidate.json").read_bytes()
            retained = ROOT / "fixtures/snapshots/issue-486" / path
            for report in (RETAINED / key / "report.json", retained):
                with self.subTest(browser=browser, report=report.parent.name):
                    staged = restage(self, report, slug, browser)
                    row = staged.row
                    # The receipt is the plan as the hosted workflow printed it.
                    self.assertEqual(json.dumps(row, indent=2) + "\n", receipt.decode())
                    self.assertEqual(
                        (row["action"], row["selector"], row["evidence_key"]),
                        ("add", selector, key),
                    )
                    self.assertEqual(row["reused"], list(catalog_candidate.REUSE))
                    self.assertTrue(catalog_candidate.eligible(row))
                    self.assertEqual(staged.added, staged.committed)
                    self.assertEqual(
                        [len(items) for items in staged.added.values()], [1, 1, 1]
                    )
                    self.assertEqual(staged.evidence["candidate.json"], receipt)
                    for name in ("matrix.json", "samples/snapshot-1.txt"):
                        self.assertEqual(
                            staged.evidence[name], (report.parent / name).read_bytes()
                        )
            (profile,) = staged.added["profiles"]
            (hints,) = staged.added["components"]
            (template,) = staged.added["templates"]
            target = catalog_candidate.TARGETS[browser, platform]
            base = selectors[target.base_selector]
            digest = key[:12]
            # Every layer but the hints comes from the browser's own row.
            self.assertEqual(
                profile["composition"],
                {
                    **base["composition"],
                    "ClientHints": f"{browser}_{slug}_{digest}_hints",
                },
            )
            self.assertEqual(
                profile["templates"],
                {"Navigation": f"{browser}_{slug}_{digest}_navigation"},
            )
            self.assertEqual(hints["base"], base["composition"]["ClientHints"])
            self.assertEqual(template["base"], base["templates"]["Navigation"])
            # The brand list is the one the branded build sent.
            self.assertEqual(hints["values"]["hints"][0]["value"]["value"], brands)
            provenance = json.loads(
                (retained.parent / "provenance.json").read_text(encoding="utf-8-sig")
            )
            self.assertEqual(provenance["browser_build"], row["build"])
            # A local capture names no workflow run.
            self.assertEqual(provenance["run_id"], row["source"].get("run_id"))
            if slug != "linux":
                self.assertEqual(provenance["browser_sha256"], row["browser_sha256"])
                self.assertEqual(provenance["browser_signature"], "Valid")
                if slug == "macos":
                    self.assertEqual(profile["metadata"]["platform"], "Macos")
                    self.assertIn(
                        "Notarized Developer ID", provenance["browser_assessment"]
                    )
                    values = {
                        item["name"]: item["value"]["value"]
                        for item in hints["values"]["hints"]
                    }
                    self.assertEqual(values["sec-ch-ua-platform"], '"macOS"')
            else:
                # The binary identifies the browser, not the launcher script.
                self.assertEqual(
                    provenance["browser_binary_sha256"], row["browser_sha256"]
                )
                self.assertEqual(
                    provenance["package_index_signer"],
                    vendor_stable.APT[browser].fingerprints[0],
                )
                self.assertEqual(profile["metadata"]["platform"], "Linux")
                agents = {
                    field["value"]
                    for name in ("http1_fields", "http2_fields", "http3_fields")
                    for field in template["values"][name]
                    if field.get("name", "").lower() == "user-agent"
                }
                self.assertEqual(len(agents), 1)
                self.assertIn("(X11; Linux x86_64)", agents.pop())
                values = {
                    item["name"]: item["value"]["value"]
                    for item in hints["values"]["hints"]
                }
                self.assertEqual(values["sec-ch-ua-platform"], '"Linux"')

    def test_retained_family_reports_verify_the_landed_rows(self):
        before = read_catalog(ROOT / catalog_candidate.CATALOG)
        for browser, path, key, selector, _ in LANDED_FAMILY:
            with self.subTest(selector=selector):
                report = ROOT / "fixtures/snapshots/issue-486" / path
                row, samples = catalog_candidate.plan(report)
                self.assertEqual((row["action"], row["selector"]), ("verify", selector))
                self.assertEqual((row["changed"], row["reused"]), ([], []))
                catalog_candidate.stage(row, samples, report)
                self.assertEqual(read_catalog(ROOT / catalog_candidate.CATALOG), before)
                # What the installed library sent for the landed row.
                emitted = probe.read_fields(
                    (RETAINED / key / "peer-snapshot.txt").read_text(encoding="utf-8")
                )
                self.assertEqual(emitted["client_version"], selector)
                differences = verify_catalog_candidate.compare(
                    emitted, samples, browser
                )
                self.assertFalse(any(differences.values()), differences)
                recorded = json.loads(
                    (RETAINED / key / "verification.json").read_bytes()
                )
                self.assertEqual(
                    (recorded["status"], recorded["candidate_id"]),
                    ("match", row["id"]),
                )

    def test_landed_family_row_does_not_match_another_browsers_capture(self):
        # The verifier tells the family apart: what the library sent for one
        # browser's row differs from every other browser's samples.
        samples = {}
        emitted = {}
        for browser, path, key, _, _ in LANDED_FAMILY[:3]:
            _, samples[browser] = catalog_candidate.plan(
                ROOT / "fixtures/snapshots/issue-486" / path
            )
            emitted[browser] = probe.read_fields(
                (RETAINED / key / "peer-snapshot.txt").read_text(encoding="utf-8")
            )
        _, samples["chrome"] = catalog_candidate.plan(WINDOWS_REPORT)
        for row, sent in emitted.items():
            for captured, observed in samples.items():
                if captured == row:
                    continue
                with self.subTest(row=row, captured=captured):
                    differences = verify_catalog_candidate.compare(
                        sent, observed, captured
                    )
                    self.assertTrue(differences["h2_start_fields"])
                    self.assertTrue(differences["h3_next_fields"])

    def test_capture_of_one_browser_never_plans_a_row_of_another(self):
        chrome = WINDOWS_REPORT.parent / "samples"
        edge = (
            ROOT / "fixtures/snapshots/issue-486/edge/157.0.4341.60/headed-windows-x64"
        )
        for browser, source, sample_browser in (
            # Chrome's executable, started as each family browser.
            ("edge", chrome, "chrome"),
            ("brave", chrome, "chrome"),
            ("opera", chrome, "chrome"),
            # Edge's executable, started as Chrome or as Brave.
            ("chrome", edge, "edge"),
            ("brave", edge, "edge"),
        ):
            with self.subTest(planned=browser, captured=sample_browser):
                report = family_capture(
                    self, browser, source, sample_browser=sample_browser
                )
                with self.assertRaisesRegex(ValueError, "brand lists"):
                    catalog_candidate.plan(report)

    def test_report_of_one_browser_is_refused_for_another(self):
        # A Chrome report whose browser is renamed no longer holds the bytes
        # of the baseline it was compared with.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / "capture"
            shutil.copytree(WINDOWS_REPORT.parent, work)
            report = json.loads((work / "report.json").read_bytes())
            self.assertEqual(report["browser"], "chrome")
            report["browser"] = "edge"
            catalog_candidate.write_json(work / "report.json", report)
            with self.assertRaisesRegex(ValueError, "pinned baseline"):
                catalog_candidate.plan(work / "report.json")
        # An Edge sample is not a Chrome sample.
        sample = probe.read_sample(
            ROOT
            / "fixtures/snapshots/issue-486/edge/157.0.4341.60"
            / "headed-windows-x64/snapshot-1.txt",
            "chrome",
        )
        self.assertIn("sample client differs", sample.artifact.error)
