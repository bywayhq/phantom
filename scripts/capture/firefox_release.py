"""Stage an official Firefox release package for a capture.

`stage` resolves the current stable version from Mozilla's product details,
or takes a pinned one, downloads the package for a probe platform from
Mozilla's release host, and checks it against the SHA-256 that the release's
own `SHA256SUMS` lists. It prints the version, URL and digest as JSON. The
requests carry a generic client name and nothing else.

Nothing is installed: the caller unpacks the package and runs the browser
from the unpacked files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path

RELEASES = "https://ftp.mozilla.org/pub/firefox/releases"
VERSIONS = "https://product-details.mozilla.org/1.0/firefox_versions.json"
USER_AGENT = "curl"
MAX_METADATA_BYTES = 8 * 1024 * 1024
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
# A release version: a major, a minor, and an optional patch.
VERSION = re.compile(r"[1-9][0-9]{1,3}\.[0-9]{1,2}(?:\.[0-9]{1,2})?")
# The package of the en-US build for each probe platform, as SHA256SUMS
# names it under the release directory.
PACKAGES = {
    "macos-arm64": "mac/en-US/Firefox {version}.dmg",
    "windows-x64": "win64/en-US/Firefox Setup {version}.exe",
    "linux-x64": "linux-x86_64/en-US/firefox-{version}.tar.xz",
}

Fetch = Callable[[str, int], bytes]


def fetch(url: str, limit: int) -> bytes:
    if not url.startswith(("https://ftp.mozilla.org/", "https://product-details.")):
        raise ValueError(f"refusing a URL outside Mozilla's hosts: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=300) as response:  # noqa: S310
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{url} exceeds {limit} bytes")
    return data


def checked_version(version: str) -> str:
    if not VERSION.fullmatch(version):
        raise ValueError(f"not a Firefox release version: {version!r}")
    return version


def latest_version(document: bytes) -> str:
    """The current stable version in Mozilla's product-details document."""
    versions = json.loads(document)
    if not isinstance(versions, dict):
        raise ValueError("product details are not an object")
    return checked_version(str(versions.get("LATEST_FIREFOX_VERSION", "")))


def package_path(platform: str, version: str) -> str:
    if platform not in PACKAGES:
        raise ValueError(f"no Firefox package for platform {platform!r}")
    return PACKAGES[platform].format(version=checked_version(version))


def package_url(platform: str, version: str) -> str:
    path = urllib.parse.quote(package_path(platform, version))
    return f"{RELEASES}/{version}/{path}"


def listed_sha256(sums: bytes, path: str) -> str:
    """The digest that a release's SHA256SUMS lists for `path`."""
    digests = set()
    for line in sums.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if separator and name == path:
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError(f"SHA256SUMS has a malformed digest for {path}")
            digests.add(digest)
    if len(digests) != 1:
        raise ValueError(f"SHA256SUMS lists {len(digests)} digests for {path}")
    return digests.pop()


def stage(
    platform: str,
    directory: Path,
    *,
    version: str | None = None,
    sha256: str | None = None,
    fetch: Fetch = fetch,
) -> dict:
    """Download and check one package into the empty `directory`."""
    if any(directory.iterdir()):
        raise ValueError(f"{directory} is not empty")
    resolved = version is None
    if version is None:
        version = latest_version(fetch(VERSIONS, MAX_METADATA_BYTES))
    path = package_path(platform, version)
    sums_url = f"{RELEASES}/{version}/SHA256SUMS"
    expected = listed_sha256(fetch(sums_url, MAX_METADATA_BYTES), path)
    if sha256 is not None and sha256 != expected:
        raise ValueError(
            f"pinned SHA-256 {sha256} differs from Mozilla's {expected} for {path}"
        )
    url = package_url(platform, version)
    data = fetch(url, MAX_PACKAGE_BYTES)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"{url} has SHA-256 {actual}, expected {expected}")
    package = directory / Path(path).name.replace(" ", "-")
    package.write_bytes(data)
    return {
        "platform": platform,
        "version": version,
        "version_source": VERSIONS if resolved else "pinned",
        "package": package.name,
        "package_url": url,
        "package_sha256": expected,
        "package_sha256_source": sums_url,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--platform", choices=sorted(PACKAGES), required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--version", help="pin a release instead of the current one")
    parser.add_argument("--sha256", help="require this digest of the package as well")
    args = parser.parse_args(argv)
    try:
        staged = stage(
            args.platform,
            args.directory,
            version=args.version or None,
            sha256=args.sha256 or None,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(staged, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
