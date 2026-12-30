"""Name a vendor's current stable browser package from the vendor's own index.

Prints one JSON object: the version, the package URL and SHA-256, and the
URL and SHA-256 of every index document that named them. It downloads no
package. Every request goes to a host in `HOSTS` and carries no cookie, no
credential and urllib's default headers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

# The vendors' own hosts. Brave publishes its release packages and their
# digests as assets of its GitHub releases.
HOSTS = {
    "brave": ("versions.brave.com", "github.com"),
    "opera": ("get.opera.com",),
}
MAX_INDEX_BYTES = 4 * 1024 * 1024
SHA256 = r"[0-9a-f]{64}"
Fetch = Callable[[str], bytes]


class Index:
    """Reads index documents of one vendor and records each one it read."""

    def __init__(self, browser: str, fetch: Fetch):
        self.browser = browser
        self.fetch = fetch
        self.documents: list[dict] = []

    def read(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in HOSTS[self.browser]:
            raise ValueError(f"{url} is not on a host of the {self.browser} vendor")
        data = self.fetch(url)
        if len(data) > MAX_INDEX_BYTES:
            raise ValueError(f"{url} exceeds {MAX_INDEX_BYTES} bytes")
        self.documents.append({"url": url, "sha256": hashlib.sha256(data).hexdigest()})
        return data.decode("ascii")


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
        return response.read(MAX_INDEX_BYTES + 1)


def brave_windows(index: Index) -> tuple[str, str, str]:
    """Brave's release channel pointer, then the digest file of that release."""
    version = index.read(
        "https://versions.brave.com/latest/release-windows-x64.version"
    ).strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"unexpected Brave release version {version!r}")
    name = f"brave-v{version}-win32-x64.zip"
    url = f"https://github.com/brave/brave-browser/releases/download/v{version}/{name}"
    listed = index.read(f"{url}.sha256")
    match = re.fullmatch(rf"({SHA256}) [ *]{re.escape(name)}\n?", listed)
    if match is None:
        raise ValueError(f"the digest file does not name {name}")
    return version, url, match[1]


def opera_versions(listing: str) -> list[str]:
    """The builds in Opera's desktop directory listing, newest last."""
    versions = set(re.findall(r'href="([0-9]+(?:\.[0-9]+){3})/"', listing))
    return sorted(versions, key=lambda item: [int(part) for part in item.split(".")])


def opera_windows(index: Index) -> tuple[str, str, str]:
    """The newest build in Opera's desktop directory, then its digest file.

    The directory holds stable builds only. A newest build without a Windows
    installer fails here; an older build is never taken in its place.
    """
    root = "https://get.opera.com/pub/opera/desktop/"
    versions = opera_versions(index.read(root))
    if not versions:
        raise ValueError("Opera's desktop directory lists no build")
    version = versions[-1]
    url = f"{root}{version}/win/Opera_{version}_Setup_x64.exe"
    digest = index.read(f"{url}.sha256sum").strip()
    if not re.fullmatch(SHA256, digest):
        raise ValueError("Opera's digest file holds no SHA-256")
    return version, url, digest


SOURCES = {
    ("brave", "windows-x64"): brave_windows,
    ("opera", "windows-x64"): opera_windows,
}


def resolve(browser: str, platform: str, fetch: Fetch = fetch) -> dict:
    source = SOURCES.get((browser, platform))
    if source is None:
        raise ValueError(f"no stable package source for {browser} on {platform}")
    index = Index(browser, fetch)
    version, url, digest = source(index)
    return {
        "browser": browser,
        "platform": platform,
        "version": version,
        "package_url": url,
        "package_sha256": digest,
        "index": index.documents,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("browser")
    parser.add_argument("platform")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(resolve(args.browser, args.platform), indent=2))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
