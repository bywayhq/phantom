"""Unpack a Chrome package from Google's update service without installing it.

The update service serves each stable build as a CRX3 file: a signed header
followed by a ZIP archive. The archive holds one payload beside its metadata.
On macOS the payload is the disk image. On Windows it is the installer, which
carries the browser's files as an embedded 7z archive, `chrome.7z`; that
archive holds a `Chrome-bin` tree that runs from where it is extracted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import re
import shutil
import struct
import zipfile
import zlib
from pathlib import Path

CRX_MAGIC = b"Cr24"
CRX_VERSION = 3
SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
# Signature, format version, start header CRC, then the start header itself:
# the offset, size and CRC of the archive's trailing header.
SEVEN_ZIP_SIGNATURE_HEADER = struct.Struct("<6s2sIQQI")
ARCHIVE_NAME = "chrome.7z"
PAYLOAD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
METADATA = ("manifest.json", "_metadata/")


def extract_payload(package: Path, directory: Path) -> Path:
    """Write the package's single payload into `directory` and return its path."""
    with package.open("rb") as file:
        header = file.read(12)
    if len(header) != 12 or header[:4] != CRX_MAGIC:
        raise ValueError("package is not a CRX file")
    if struct.unpack_from("<I", header, 4)[0] != CRX_VERSION:
        raise ValueError("package is not a CRX3 file")
    with zipfile.ZipFile(package) as archive:
        payloads = [
            entry
            for entry in archive.infolist()
            if not entry.filename.startswith(METADATA)
        ]
        if len(payloads) != 1:
            raise ValueError("package does not hold exactly one payload")
        entry = payloads[0]
        # The name comes from the package. Accept only a plain file name.
        if PAYLOAD_NAME.fullmatch(entry.filename) is None:
            raise ValueError(f"unexpected payload name {entry.filename!r}")
        manifest = json.loads(archive.read("manifest.json"))
        if manifest.get("name") != entry.filename:
            raise ValueError("package manifest names a different payload")
        target = directory / entry.filename
        with archive.open(entry) as source, target.open("xb") as output:
            shutil.copyfileobj(source, output, 1 << 20)
    return target


def carve_installer_archive(installer: Path, output: Path) -> None:
    """Copy the one 7z archive embedded in a Chrome installer to `output`."""
    with (
        installer.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        archives = []
        position = data.find(SEVEN_ZIP_MAGIC)
        while position >= 0:
            end = position + SEVEN_ZIP_SIGNATURE_HEADER.size
            if end <= len(data):
                _, _, start_crc, offset, size, _ = (
                    SEVEN_ZIP_SIGNATURE_HEADER.unpack_from(data, position)
                )
                # The magic bytes can occur by chance; the CRC cannot.
                if zlib.crc32(data[position + 12 : end]) == start_crc:
                    archives.append((position, end + offset + size))
            position = data.find(SEVEN_ZIP_MAGIC, position + 1)
        if len(archives) != 1:
            raise ValueError(
                f"installer holds {len(archives)} 7z archives, expected one"
            )
        start, end = archives[0]
        if end > len(data):
            raise ValueError("embedded 7z archive is truncated")
        with output.open("xb") as target:
            for chunk in range(start, end, 1 << 20):
                target.write(data[chunk : min(chunk + (1 << 20), end)])


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="CRX3 file from the update service")
    parser.add_argument("directory", type=Path, help="existing directory to unpack to")
    args = parser.parse_args()
    payload = extract_payload(args.package, args.directory)
    result = {
        "payload": payload.name,
        "payload_sha256": sha256(payload),
        "archive": None,
    }
    if payload.suffix == ".exe":
        carve_installer_archive(payload, args.directory / ARCHIVE_NAME)
        result["archive"] = ARCHIVE_NAME
    print(json.dumps(result))


if __name__ == "__main__":
    main()
