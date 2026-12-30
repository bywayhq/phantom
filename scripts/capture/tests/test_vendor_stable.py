"""Name a vendor's stable package from index documents, without the network."""

import hashlib
import unittest

from scripts.capture import vendor_stable

DIGEST = "3b0d195a71f5264e5bd22195adc22cd7d97ec1189b217d6e9c1a7b1dab6db891"
BRAVE_ZIP = (
    "https://github.com/brave/brave-browser/releases/download/v1.101.68/"
    "brave-v1.101.68-win32-x64.zip"
)
OPERA_ROOT = "https://get.opera.com/pub/opera/desktop/"
OPERA_LISTING = (
    '<a href="../">../</a>\n'
    '<a href="99.0.4788.9/">99.0.4788.9/</a>\n'
    '<a href="142.0.6098.63/">142.0.6098.63/</a>\n'
    '<a href="142.0.6098.9/">142.0.6098.9/</a>\n'
    '<a href="snapshots/">snapshots/</a>\n'
)
OPERA_SETUP = f"{OPERA_ROOT}142.0.6098.63/win/Opera_142.0.6098.63_Setup_x64.exe"


def served(documents):
    def fetch(url):
        return documents[url].encode()

    return fetch


class VendorStableTests(unittest.TestCase):
    def test_brave_package_comes_from_the_channel_pointer_and_digest_file(self):
        documents = {
            "https://versions.brave.com/latest/release-windows-x64.version": (
                "1.101.68\n"
            ),
            f"{BRAVE_ZIP}.sha256": f"{DIGEST}  brave-v1.101.68-win32-x64.zip",
        }
        package = vendor_stable.resolve("brave", "windows-x64", served(documents))
        self.assertEqual(
            (package["version"], package["package_url"], package["package_sha256"]),
            ("1.101.68", BRAVE_ZIP, DIGEST),
        )
        # Provenance names every index document by the bytes that were read.
        self.assertEqual(
            package["index"],
            [
                {"url": url, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                for url, text in documents.items()
            ],
        )

    def test_brave_digest_for_another_file_is_refused(self):
        documents = {
            "https://versions.brave.com/latest/release-windows-x64.version": "1.101.68",
            f"{BRAVE_ZIP}.sha256": f"{DIGEST}  brave-v1.101.68-win32-arm64.zip\n",
        }
        with self.assertRaisesRegex(ValueError, "does not name"):
            vendor_stable.resolve("brave", "windows-x64", served(documents))

    def test_brave_version_cannot_redirect_the_package_path(self):
        for version in ("1.101", "1.101.68/../../x", "<Error>", ""):
            documents = {
                "https://versions.brave.com/latest/release-windows-x64.version": version
            }
            with self.subTest(version=version), self.assertRaises(ValueError):
                vendor_stable.resolve("brave", "windows-x64", served(documents))

    def test_opera_package_is_the_newest_listed_build(self):
        self.assertEqual(
            vendor_stable.opera_versions(OPERA_LISTING),
            ["99.0.4788.9", "142.0.6098.9", "142.0.6098.63"],
        )
        documents = {OPERA_ROOT: OPERA_LISTING, f"{OPERA_SETUP}.sha256sum": DIGEST}
        package = vendor_stable.resolve("opera", "windows-x64", served(documents))
        self.assertEqual(
            (package["version"], package["package_url"], package["package_sha256"]),
            ("142.0.6098.63", OPERA_SETUP, DIGEST),
        )
        self.assertEqual([item["url"] for item in package["index"]], list(documents))

    def test_opera_build_without_a_windows_installer_is_not_replaced(self):
        # The newest build has no digest file. An older build is not taken.
        documents = {OPERA_ROOT: OPERA_LISTING}
        with self.assertRaises(KeyError):
            vendor_stable.resolve("opera", "windows-x64", served(documents))
        documents[f"{OPERA_SETUP}.sha256sum"] = "<html>not found</html>"
        with self.assertRaisesRegex(ValueError, "no SHA-256"):
            vendor_stable.resolve("opera", "windows-x64", served(documents))

    def test_only_vendor_hosts_over_https_are_read(self):
        index = vendor_stable.Index("opera", served({}))
        for url in (
            "http://get.opera.com/pub/opera/desktop/",
            "https://get.opera.com.example/pub/opera/desktop/",
            "https://versions.brave.com/latest/release-windows-x64.version",
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "vendor"):
                index.read(url)
        self.assertEqual(index.documents, [])

    def test_unknown_browser_or_platform_has_no_source(self):
        for browser, platform in (("edge", "windows-x64"), ("brave", "freebsd-x64")):
            with (
                self.subTest(browser=browser),
                self.assertRaisesRegex(ValueError, "no stable package source"),
            ):
                vendor_stable.resolve(browser, platform, served({}))


if __name__ == "__main__":
    unittest.main()
