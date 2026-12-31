"""Name a vendor's current stable browser package from the vendor's own index.

Prints one JSON object: the version, the package URL and SHA-256, and the
URL and SHA-256 of every index document that named them. It downloads no
package. Every request goes to a host in `HOSTS` and carries no cookie, no
credential and urllib's default headers.

A Linux package is named by the vendor's apt repository. Its `InRelease`
file must carry a valid OpenPGP signature from a key whose fingerprint is
pinned in `APT`, and it names the SHA-256 of the package index that names
the package. That check runs `gpg`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

# The vendors' own hosts. Brave publishes its release packages and their
# digests as assets of its GitHub releases.
HOSTS = {
    "edge": ("packages.microsoft.com", "edgeupdates.microsoft.com"),
    "brave": (
        "versions.brave.com",
        "github.com",
        "brave-browser-apt-release.s3.brave.com",
    ),
    "opera": ("get.opera.com", "deb.opera.com"),
}
MAX_INDEX_BYTES = 4 * 1024 * 1024
SHA256 = r"[0-9a-f]{64}"
Fetch = Callable[[str], bytes]
# Given a vendor's key file and a signed `InRelease` file, returns the signed
# text and the fingerprint of the primary key that signed it.
Verify = Callable[[bytes, bytes], tuple[bytes, str]]


@dataclass(frozen=True)
class AptRepository:
    """A vendor's apt repository and the keys trusted to sign its index."""

    root: str
    component: str
    package: str
    key: str  # the vendor's published key file; trusted only by fingerprint
    fingerprints: tuple[str, ...]
    # Packages of this repository that the browser package depends on and no
    # Ubuntu repository has. They are named by the same signed index.
    companions: tuple[str, ...] = ()

    @property
    def index(self):
        return f"{self.component}/binary-amd64/Packages"


APT = {
    "edge": AptRepository(
        root="https://packages.microsoft.com/repos/edge/",
        component="main",
        package="microsoft-edge-stable",
        key="https://packages.microsoft.com/keys/microsoft.asc",
        fingerprints=("BC528686B50D79E339D3721CEB3E94ADBE1229CF",),
    ),
    "brave": AptRepository(
        root="https://brave-browser-apt-release.s3.brave.com/",
        component="main",
        package="brave-browser",
        key=(
            "https://brave-browser-apt-release.s3.brave.com/"
            "brave-browser-archive-keyring.gpg"
        ),
        fingerprints=("DBF1A116C220B8C7164F98230686B78420038257",),
        # Holds the repository's own signing keys.
        companions=("brave-keyring",),
    ),
    "opera": AptRepository(
        root="https://deb.opera.com/opera-stable/",
        component="non-free",
        package="opera-stable",
        key="https://deb.opera.com/archive.key",
        # Opera's 2025 archive key, which expires in May 2027.
        fingerprints=("6C86BE214648376680CA957B11EE8C00B693A745",),
    ),
}


class Index:
    """Reads index documents of one vendor and records each one it read."""

    def __init__(self, browser: str, fetch: Fetch):
        self.browser = browser
        self.fetch = fetch
        self.documents: list[dict] = []

    def read(self, url: str) -> str:
        return self.read_bytes(url).decode("ascii")

    def read_bytes(self, url: str) -> bytes:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in HOSTS[self.browser]:
            raise ValueError(f"{url} is not on a host of the {self.browser} vendor")
        data = self.fetch(url)
        if len(data) > MAX_INDEX_BYTES:
            raise ValueError(f"{url} exceeds {MAX_INDEX_BYTES} bytes")
        self.documents.append({"url": url, "sha256": hashlib.sha256(data).hexdigest()})
        return data


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
        return response.read(MAX_INDEX_BYTES + 1)


def brave_release(index: Index, channel: str, name: str) -> tuple[str, str, str]:
    """Brave's release channel pointer, then the digest file of one asset.

    `name` is the asset's file name, with `{version}` for the release.
    """
    version = index.read(
        f"https://versions.brave.com/latest/release-{channel}.version"
    ).strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"unexpected Brave release version {version!r}")
    name = name.format(version=version)
    url = f"https://github.com/brave/brave-browser/releases/download/v{version}/{name}"
    listed = index.read(f"{url}.sha256")
    match = re.fullmatch(rf"({SHA256}) [ *]{re.escape(name)}\n?", listed)
    if match is None:
        raise ValueError(f"the digest file does not name {name}")
    return version, url, match[1]


def brave_windows(index: Index) -> tuple[str, str, str]:
    return brave_release(index, "windows-x64", "brave-v{version}-win32-x64.zip")


def brave_macos(index: Index) -> tuple[str, str, str]:
    """The signed disk image. The release's `darwin` ZIP is not signed."""
    return brave_release(index, "macos-arm64", "Brave-Browser-arm64.dmg")


def opera_versions(listing: str) -> list[str]:
    """The builds in Opera's desktop directory listing, newest last."""
    versions = set(re.findall(r'href="([0-9]+(?:\.[0-9]+){3})/"', listing))
    return sorted(versions, key=lambda item: [int(part) for part in item.split(".")])


def opera_release(index: Index, path: str) -> tuple[str, str, str]:
    """The newest build in Opera's desktop directory, then its digest file.

    The directory holds stable builds only. A newest build without the asked
    package fails here; an older build is never taken in its place.
    """
    root = "https://get.opera.com/pub/opera/desktop/"
    versions = opera_versions(index.read(root))
    if not versions:
        raise ValueError("Opera's desktop directory lists no build")
    version = versions[-1]
    url = f"{root}{version}/{path.format(version=version)}"
    digest = index.read(f"{url}.sha256sum").strip()
    if not re.fullmatch(SHA256, digest):
        raise ValueError("Opera's digest file holds no SHA-256")
    return version, url, digest


def opera_windows(index: Index) -> tuple[str, str, str]:
    return opera_release(index, "win/Opera_{version}_Setup_x64.exe")


def opera_macos(index: Index) -> tuple[str, str, str]:
    """The arm64 update archive, which holds the whole application."""
    return opera_release(index, "mac/Opera_{version}_Autoupdate_arm64.tar.xz")


EDGE_PACKAGES = "https://msedge.sf.dl.delivery.mp.microsoft.com/"


def edge_macos(index: Index) -> tuple[str, str, str]:
    """The newest stable universal installer in Microsoft's Edge update list."""
    products = json.loads(
        index.read_bytes("https://edgeupdates.microsoft.com/api/products")
    )
    releases = [
        release
        for product in products
        if product["Product"] == "Stable"
        for release in product["Releases"]
        if release["Platform"] == "MacOS" and release["Architecture"] == "universal"
    ]
    if not releases:
        raise ValueError("Microsoft lists no stable Edge for macOS")
    if any(
        not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", release["ProductVersion"])
        for release in releases
    ):
        raise ValueError("unexpected Edge release version")
    newest = max(
        releases,
        key=lambda release: deb_version_key(release["ProductVersion"]),
    )
    version = newest["ProductVersion"]
    packages = [item for item in newest["Artifacts"] if item["ArtifactName"] == "pkg"]
    if len(packages) != 1:
        raise ValueError(f"Edge {version} has no single installer package")
    package = packages[0]
    url, digest = package["Location"], package["Hash"].lower()
    if (
        package["HashAlgorithm"] != "SHA256"
        or not re.fullmatch(SHA256, digest)
        or not url.startswith(EDGE_PACKAGES)
        or not re.fullmatch(r"[A-Za-z0-9/._-]+", url[len(EDGE_PACKAGES) :])
        or not url.endswith(f"/MicrosoftEdge-{version}.pkg")
    ):
        raise ValueError("Microsoft's list names no usable Edge package")
    return version, url, digest


def gpg_verify(key: bytes, signed: bytes) -> tuple[bytes, str]:
    """Check a clear-signed file with gpg, in a keyring that holds only `key`."""
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        (home / "key").write_bytes(key)
        (home / "signed").write_bytes(signed)
        base = ["gpg", "--homedir", str(home), "--batch", "--no-tty", "--quiet"]
        subprocess.run(  # noqa: S603
            [*base, "--import", str(home / "key")], check=True, capture_output=True
        )
        result = subprocess.run(  # noqa: S603
            [
                *base,
                "--status-fd",
                "1",
                "--output",
                str(home / "text"),
                "--decrypt",
                str(home / "signed"),
            ],
            check=False,
            capture_output=True,
        )
        valid = [
            line.split()
            for line in result.stdout.decode("ascii", "replace").splitlines()
            if line.startswith("[GNUPG:] VALIDSIG ")
        ]
        if result.returncode != 0 or len(valid) != 1:
            raise ValueError("the index carries no single valid signature")
        # The last field is the fingerprint of the primary key.
        return (home / "text").read_bytes(), valid[0][-1]


def deb_version_key(version: str) -> list[int]:
    return [int(part) for part in re.split(r"[.-]", version)]


def apt_package(repository: AptRepository, index: Index, verify: Verify):
    """The newest package version in a signed apt index."""
    key = index.read_bytes(repository.key)
    signed = index.read_bytes(f"{repository.root}dists/stable/InRelease")
    release, fingerprint = verify(key, signed)
    if fingerprint not in repository.fingerprints:
        raise ValueError(f"the index is signed by an unpinned key, {fingerprint}")
    listed = re.findall(
        rf"^ ({SHA256}) +[0-9]+ {re.escape(repository.index)}$",
        release.decode("ascii"),
        re.MULTILINE,
    )
    if len(listed) != 1:
        raise ValueError(f"the signed index does not name {repository.index} once")
    packages = index.read_bytes(f"{repository.root}dists/stable/{repository.index}")
    if hashlib.sha256(packages).hexdigest() != listed[0]:
        raise ValueError("the package index differs from the signed digest")
    stanzas = [
        dict(
            line.split(": ", 1)
            for line in stanza.splitlines()
            if ": " in line and not line.startswith(" ")
        )
        for stanza in packages.decode("utf-8").split("\n\n")
    ]
    version, url, digest = newest_package(
        repository, stanzas, repository.package, "amd64"
    )
    companions = []
    for name in repository.companions:
        found = newest_package(repository, stanzas, name, "all")
        companions.append(
            dict(
                zip(
                    ("package", "version", "url", "sha256"), (name, *found), strict=True
                )
            )
        )
    return version, url, digest, fingerprint, companions


def newest_package(repository: AptRepository, stanzas, package: str, architecture):
    """The newest version of one package among the stanzas of a signed index."""
    newest = None
    for fields in stanzas:
        if fields.get("Package") != package:
            continue
        if fields.get("Architecture") != architecture:
            continue
        version = fields.get("Version", "")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]+)?", version):
            raise ValueError(f"unexpected package version {version!r}")
        if newest is None or deb_version_key(version) > deb_version_key(
            newest["Version"]
        ):
            newest = fields
    if newest is None:
        raise ValueError(f"the package index lists no {package}")
    filename, digest = newest.get("Filename", ""), newest.get("SHA256", "")
    # A file name can add a package revision or leave out the architecture.
    name = rf"{re.escape(package)}_{re.escape(newest['Version'])}(?:-[0-9]+)?"
    if not re.fullmatch(
        rf"pool/[a-z0-9/._+-]+/{name}(?:_{architecture})?\.deb", filename
    ):
        raise ValueError(f"unexpected package path {filename!r}")
    if ".." in filename or not re.fullmatch(SHA256, digest):
        raise ValueError("the package index names no usable package")
    return newest["Version"], f"{repository.root}{filename}", digest


SOURCES = {
    ("brave", "windows-x64"): brave_windows,
    ("opera", "windows-x64"): opera_windows,
    ("edge", "macos-arm64"): edge_macos,
    ("brave", "macos-arm64"): brave_macos,
    ("opera", "macos-arm64"): opera_macos,
}


def resolve(
    browser: str, platform: str, fetch: Fetch = fetch, verify: Verify = gpg_verify
) -> dict:
    source = SOURCES.get((browser, platform))
    repository = APT.get(browser) if platform == "linux-x64" else None
    if source is None and repository is None:
        raise ValueError(f"no stable package source for {browser} on {platform}")
    index = Index(browser, fetch)
    signer = None
    companions = []
    if repository is not None:
        version, url, digest, signer, companions = apt_package(
            repository, index, verify
        )
    else:
        version, url, digest = source(index)
    package = {
        "browser": browser,
        "platform": platform,
        "version": version,
        "package_url": url,
        "package_sha256": digest,
        "index": index.documents,
    }
    if signer:
        package["index_signer"] = signer
        package["companions"] = companions
    return package


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("browser")
    parser.add_argument("platform")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(resolve(args.browser, args.platform), indent=2))
    except (
        OSError,
        UnicodeDecodeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
