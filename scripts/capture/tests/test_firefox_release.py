"""Staging a Firefox release checks the package against Mozilla's own digest."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.capture import firefox_release
from scripts.capture.firefox_release import (
    latest_version,
    listed_sha256,
    package_url,
    stage,
)

PACKAGE = b"not a real disk image"
DIGEST = hashlib.sha256(PACKAGE).hexdigest()
# Lines as https://ftp.mozilla.org/pub/firefox/releases/162.0.2/SHA256SUMS has
# them, with this test's digest for the macOS package.
SUMS = (
    "3d49013a713e8b3d17782bfc691fc1990f8a29b95c6548b6916b9c7a15106a31"
    "  linux-x86_64/en-US/firefox-162.0.2.tar.xz\n"
    f"{DIGEST}  mac/en-US/Firefox 162.0.2.dmg\n"
    "5c5920bc40f1bc130adfefa1a97ccf39153f9fac7ebcacbb40788f605a7d7b93"
    "  win64/en-US/Firefox Setup 162.0.2.exe\n"
).encode()


def server(package=PACKAGE, sums=SUMS):
    requested = []

    def fetch(url, limit):
        requested.append(url)
        if url == firefox_release.VERSIONS:
            return b'{"LATEST_FIREFOX_VERSION": "162.0.2", "FIREFOX_ESR": "153.9.0esr"}'
        if url.endswith("/SHA256SUMS"):
            return sums
        return package

    return fetch, requested


class ReleaseTests(unittest.TestCase):
    def test_package_urls_name_the_official_release_host(self) -> None:
        base = "https://ftp.mozilla.org/pub/firefox/releases/162.0.2"
        self.assertEqual(
            package_url("macos-arm64", "162.0.2"),
            f"{base}/mac/en-US/Firefox%20162.0.2.dmg",
        )
        self.assertEqual(
            package_url("windows-x64", "162.0.2"),
            f"{base}/win64/en-US/Firefox%20Setup%20162.0.2.exe",
        )
        self.assertEqual(
            package_url("linux-x64", "162.0"),
            "https://ftp.mozilla.org/pub/firefox/releases/162.0"
            "/linux-x86_64/en-US/firefox-162.0.tar.xz",
        )

    def test_versions_that_are_not_stable_releases_are_refused(self) -> None:
        for version in ("163.0b7", "153.9.0esr", "164.0a1", "162", "../162.0", ""):
            with self.subTest(version=version), self.assertRaises(ValueError):
                package_url("linux-x64", version)
        with self.assertRaises(ValueError):
            latest_version(b'{"LATEST_FIREFOX_VERSION": "163.0b7"}')
        with self.assertRaises(ValueError):
            package_url("linux-arm64", "162.0.2")

    def test_digest_lookup_needs_exactly_one_entry_for_the_path(self) -> None:
        path = "mac/en-US/Firefox 162.0.2.dmg"
        self.assertEqual(listed_sha256(SUMS, path), DIGEST)
        with self.assertRaises(ValueError):
            listed_sha256(SUMS, "mac/en-US/Firefox 162.0.3.dmg")
        with self.assertRaises(ValueError):
            listed_sha256(SUMS + f"{'0' * 64}  {path}\n".encode(), path)

    def test_stage_resolves_the_current_release_and_writes_the_checked_package(
        self,
    ) -> None:
        fetch, requested = server()
        with tempfile.TemporaryDirectory() as directory:
            staged = stage("macos-arm64", Path(directory), fetch=fetch)
            self.assertEqual(Path(directory, staged["package"]).read_bytes(), PACKAGE)
        self.assertEqual(staged["version"], "162.0.2")
        self.assertEqual(staged["package"], "Firefox-162.0.2.dmg")
        self.assertEqual(staged["package_sha256"], DIGEST)
        self.assertEqual(staged["version_source"], firefox_release.VERSIONS)
        self.assertEqual(requested[0], firefox_release.VERSIONS)
        self.assertEqual(
            staged["package_sha256_source"],
            "https://ftp.mozilla.org/pub/firefox/releases/162.0.2/SHA256SUMS",
        )

    def test_a_package_that_differs_from_mozillas_digest_is_not_written(self) -> None:
        fetch, _ = server(package=b"tampered")
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                stage("macos-arm64", Path(directory), version="162.0.2", fetch=fetch)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_a_pinned_digest_must_equal_mozillas(self) -> None:
        fetch, requested = server()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                stage(
                    "macos-arm64",
                    Path(directory),
                    version="162.0.2",
                    sha256="0" * 64,
                    fetch=fetch,
                )
            staged = stage(
                "macos-arm64",
                Path(directory),
                version="162.0.2",
                sha256=DIGEST,
                fetch=fetch,
            )
        self.assertEqual(staged["version_source"], "pinned")
        self.assertNotIn(firefox_release.VERSIONS, requested)

    def test_stage_needs_an_empty_directory_and_mozillas_hosts(self) -> None:
        fetch, _ = server()
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "other").write_bytes(b"")
            with self.assertRaises(ValueError):
                stage("macos-arm64", Path(directory), fetch=fetch)
        with self.assertRaises(ValueError):
            firefox_release.fetch("https://example.com/firefox.dmg", 1)


if __name__ == "__main__":
    unittest.main()
