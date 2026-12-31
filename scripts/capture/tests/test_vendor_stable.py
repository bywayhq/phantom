"""Name a vendor's stable package from index documents, without the network."""

import hashlib
import json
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


EDGE_URL = (
    "https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/"
    "d3586723/MicrosoftEdge-159.0.4402.72.pkg"
)


def edge_products(url=EDGE_URL, algorithm="SHA256"):
    def release(version, location, platform="MacOS"):
        return {
            "Platform": platform,
            "Architecture": "universal",
            "ProductVersion": version,
            "Artifacts": [
                {"ArtifactName": "plist", "Location": "", "Hash": ""},
                {
                    "ArtifactName": "pkg",
                    "Location": location,
                    "Hash": DIGEST.upper(),
                    "HashAlgorithm": algorithm,
                },
            ],
        }

    stable = [
        release("99.0.1150.30", "old"),
        release("159.0.4402.72", url),
        release("160.0.4500.1", "windows", "Windows"),
    ]
    return json.dumps(
        [
            {"Product": "Beta", "Releases": [release("161.0.1.1", "beta")]},
            {"Product": "Stable", "Releases": stable},
        ]
    )


EDGE_PRODUCTS = "https://edgeupdates.microsoft.com/api/products"


class MacStableTests(unittest.TestCase):
    def package(self, browser, documents):
        package = vendor_stable.resolve(browser, "macos-arm64", served(documents))
        self.assertEqual([item["url"] for item in package["index"]], list(documents))
        return package["version"], package["package_url"], package["package_sha256"]

    def test_edge_package_is_the_newest_stable_macos_installer(self):
        self.assertEqual(
            self.package("edge", {EDGE_PRODUCTS: edge_products()}),
            ("159.0.4402.72", EDGE_URL, DIGEST),
        )

    def test_edge_package_on_another_host_or_digest_is_refused(self):
        for document in (
            edge_products("https://example.test/MicrosoftEdge-159.0.4402.72.pkg"),
            edge_products(EDGE_URL.replace("159.0.4402.72", "158.0.1.1")),
            edge_products(algorithm="SHA1"),
        ):
            with (
                self.subTest(document=document[-80:]),
                self.assertRaisesRegex(ValueError, "usable"),
            ):
                self.package("edge", {EDGE_PRODUCTS: document})

    def test_brave_package_is_the_signed_disk_image(self):
        url = BRAVE_ZIP.replace(
            "brave-v1.101.68-win32-x64.zip", "Brave-Browser-arm64.dmg"
        )
        documents = {
            "https://versions.brave.com/latest/release-macos-arm64.version": "1.101.68",
            f"{url}.sha256": f"{DIGEST}  Brave-Browser-arm64.dmg\n",
        }
        self.assertEqual(self.package("brave", documents), ("1.101.68", url, DIGEST))

    def test_opera_package_is_the_arm64_update_archive(self):
        url = (
            f"{OPERA_ROOT}142.0.6098.63/mac/Opera_142.0.6098.63_Autoupdate_arm64.tar.xz"
        )
        documents = {OPERA_ROOT: OPERA_LISTING, f"{url}.sha256sum": DIGEST}
        self.assertEqual(
            self.package("opera", documents), ("142.0.6098.63", url, DIGEST)
        )


EDGE = vendor_stable.APT["edge"]
PACKAGES = (
    "Package: microsoft-edge-stable\nArchitecture: amd64\n"
    "Version: 116.0.1938.76-1\nDepends: libc6 (>= 2.17)\n"
    f"Filename: pool/main/m/microsoft-edge-stable/"
    f"microsoft-edge-stable_116.0.1938.76-1_amd64.deb\nSHA256: {'1' * 64}\n"
    "\n"
    "Package: microsoft-edge-stable\nArchitecture: amd64\n"
    "Version: 159.0.4402.72-1\n"
    f"Filename: pool/main/m/microsoft-edge-stable/"
    f"microsoft-edge-stable_159.0.4402.72-1_amd64.deb\nSHA256: {DIGEST}\n"
    "\n"
    "Package: microsoft-edge-beta\nArchitecture: amd64\n"
    "Version: 160.0.4500.1-1\n"
    f"Filename: pool/main/m/microsoft-edge-beta/"
    f"microsoft-edge-beta_160.0.4500.1-1_amd64.deb\nSHA256: {'2' * 64}\n"
)


def release(packages=PACKAGES, path="main/binary-amd64/Packages"):
    digest = hashlib.sha256(packages.encode()).hexdigest()
    return (
        "Origin: edge stable\nSHA256:\n"
        f" {'3' * 64} 12 main/binary-arm64/Packages\n"
        f" {digest} {len(packages)} {path}\n"
    )


def apt_documents(packages=PACKAGES, signed=None):
    return {
        EDGE.key: "key",
        f"{EDGE.root}dists/stable/InRelease": signed or release(packages),
        f"{EDGE.root}dists/stable/main/binary-amd64/Packages": packages,
    }


def signed_by(fingerprint=EDGE.fingerprints[0]):
    def verify(key, signed):
        # A stand-in for gpg: the signed text is the file itself.
        return signed, fingerprint

    return verify


class AptStableTests(unittest.TestCase):
    def resolve(self, documents, verify=None):
        return vendor_stable.resolve(
            "edge", "linux-x64", served(documents), verify or signed_by()
        )

    def test_newest_package_comes_from_the_signed_index(self):
        documents = apt_documents()
        package = self.resolve(documents)
        self.assertEqual(
            (package["version"], package["package_url"], package["package_sha256"]),
            (
                "159.0.4402.72-1",
                f"{EDGE.root}pool/main/m/microsoft-edge-stable/"
                "microsoft-edge-stable_159.0.4402.72-1_amd64.deb",
                DIGEST,
            ),
        )
        self.assertEqual(package["index_signer"], EDGE.fingerprints[0])
        self.assertEqual([item["url"] for item in package["index"]], list(documents))

    def test_index_signed_by_an_unpinned_key_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unpinned key"):
            self.resolve(apt_documents(), signed_by("A" * 40))

    def test_index_without_a_valid_signature_is_refused(self):
        def verify(key, signed):
            raise ValueError("the index carries no single valid signature")

        with self.assertRaisesRegex(ValueError, "valid signature"):
            self.resolve(apt_documents(), verify)

    def test_package_index_that_differs_from_the_signed_digest_is_refused(self):
        documents = apt_documents()
        url = f"{EDGE.root}dists/stable/main/binary-amd64/Packages"
        documents[url] = PACKAGES.replace(DIGEST, "4" * 64)
        with self.assertRaisesRegex(ValueError, "signed digest"):
            self.resolve(documents)

    def test_signed_index_must_name_the_package_index(self):
        signed = release(path="main/binary-i386/Packages")
        with self.assertRaisesRegex(ValueError, "does not name"):
            self.resolve(apt_documents(signed=signed))

    def test_package_path_cannot_leave_the_pool(self):
        for filename in (
            "pool/../../x/microsoft-edge-stable_159.0.4402.72-1_amd64.deb",
            "https://example.test/microsoft-edge-stable_159.0.4402.72-1_amd64.deb",
            "pool/main/m/microsoft-edge-stable/other_159.0.4402.72-1_amd64.deb",
        ):
            packages = PACKAGES.replace(
                "pool/main/m/microsoft-edge-stable/"
                "microsoft-edge-stable_159.0.4402.72-1_amd64.deb",
                filename,
            )
            with self.subTest(filename=filename), self.assertRaises(ValueError):
                self.resolve(apt_documents(packages))

    def test_index_without_the_package_is_refused(self):
        packages = PACKAGES.replace("microsoft-edge-stable\n", "microsoft-edge-dev\n")
        with self.assertRaisesRegex(ValueError, "lists no"):
            self.resolve(apt_documents(packages))

    def test_companion_package_comes_from_the_same_signed_index(self):
        brave = vendor_stable.APT["brave"]
        pool = "pool/main/b"
        packages = (
            "Package: brave-browser\nArchitecture: amd64\nVersion: 1.101.68\n"
            "Depends: brave-keyring, ca-certificates\n"
            f"Filename: {pool}/brave-browser/brave-browser_1.101.68_amd64.deb\n"
            f"SHA256: {DIGEST}\n\n"
            "Package: brave-keyring\nArchitecture: all\nVersion: 1.9\n"
            f"Filename: {pool}/brave-keyring/brave-keyring_1.9-1.deb\n"
            f"SHA256: {'5' * 64}\n\n"
            "Package: brave-keyring\nArchitecture: all\nVersion: 1.20\n"
            f"Filename: {pool}/brave-keyring/brave-keyring_1.20-1.deb\n"
            f"SHA256: {'6' * 64}\n"
        )
        documents = {
            brave.key: "key",
            f"{brave.root}dists/stable/InRelease": release(packages),
            f"{brave.root}dists/stable/main/binary-amd64/Packages": packages,
        }
        resolve = vendor_stable.resolve
        package = resolve(
            "brave", "linux-x64", served(documents), signed_by(brave.fingerprints[0])
        )
        self.assertEqual(package["version"], "1.101.68")
        self.assertEqual(
            package["companions"],
            [
                {
                    "package": "brave-keyring",
                    "version": "1.20",
                    "url": f"{brave.root}{pool}/brave-keyring/brave-keyring_1.20-1.deb",
                    "sha256": "6" * 64,
                }
            ],
        )
        # A browser package whose companion the index does not list is refused.
        url = f"{brave.root}dists/stable/main/binary-amd64/Packages"
        without = packages.replace("Package: brave-keyring", "Package: other")
        documents[url] = without
        documents[f"{brave.root}dists/stable/InRelease"] = release(without)
        with self.assertRaisesRegex(ValueError, "lists no brave-keyring"):
            resolve(
                "brave",
                "linux-x64",
                served(documents),
                signed_by(brave.fingerprints[0]),
            )
        self.assertEqual(self.resolve(apt_documents())["companions"], [])

    def test_every_linux_browser_pins_a_signing_key(self):
        for browser, repository in vendor_stable.APT.items():
            with self.subTest(browser=browser):
                self.assertTrue(repository.fingerprints)
                for fingerprint in repository.fingerprints:
                    self.assertRegex(fingerprint, r"^[0-9A-F]{40}$")
                for url in (repository.root, repository.key):
                    host = url.split("/")[2]
                    self.assertIn(host, vendor_stable.HOSTS[browser])


if __name__ == "__main__":
    unittest.main()
