import io
import json
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from scripts.capture.chrome_update_package import (
    SEVEN_ZIP_MAGIC,
    carve_installer_archive,
    extract_payload,
)


def crx3(entries, *, magic=b"Cr24", version=3, manifest_name=None):
    """A CRX3 file: magic, version, header length, header, then a ZIP."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        for name, data in entries.items():
            output.writestr(name, data)
        payload = manifest_name or next(iter(entries))
        output.writestr("manifest.json", json.dumps({"name": payload}))
        output.writestr("_metadata/verified_contents.json", "[]")
    header = b"signed header"
    return (
        magic + struct.pack("<II", version, len(header)) + header + archive.getvalue()
    )


def seven_zip(body, trailing_header=b"trailing header"):
    """A 7z archive's signature header, packed streams and trailing header."""
    start = struct.pack(
        "<QQI", len(body), len(trailing_header), zlib.crc32(trailing_header)
    )
    return (
        SEVEN_ZIP_MAGIC
        + b"\x00\x04"
        + struct.pack("<I", zlib.crc32(start))
        + start
        + body
        + trailing_header
    )


class UpdatePackageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.output = self.work / "out"
        self.output.mkdir()

    def package(self, data):
        path = self.work / "package.crx3"
        path.write_bytes(data)
        return path

    def test_extracts_the_single_payload_after_the_signed_header(self):
        package = self.package(crx3({"GoogleChrome-1.2.3.4.dmg": b"disk image"}))
        payload = extract_payload(package, self.output)
        self.assertEqual(payload, self.output / "GoogleChrome-1.2.3.4.dmg")
        self.assertEqual(payload.read_bytes(), b"disk image")
        self.assertEqual([path.name for path in self.output.iterdir()], [payload.name])

    def test_refuses_a_file_that_is_not_crx3(self):
        for data, message in (
            (crx3({"a.exe": b""}, magic=b"PK\x03\x04"), "not a CRX file"),
            (crx3({"a.exe": b""}, version=2), "not a CRX3 file"),
            (b"Cr24", "not a CRX file"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                extract_payload(self.package(data), self.output)

    def test_refuses_a_payload_it_cannot_place_safely(self):
        for entries, manifest_name, message in (
            ({"a.exe": b"", "b.exe": b""}, None, "exactly one payload"),
            ({}, "a.exe", "exactly one payload"),
            ({"../a.exe": b""}, None, "unexpected payload name"),
            ({"nested/a.exe": b""}, None, "unexpected payload name"),
            ({"a.exe": b""}, "b.exe", "names a different payload"),
        ):
            with self.subTest(entries=sorted(entries), message=message):
                package = self.package(crx3(entries, manifest_name=manifest_name))
                with self.assertRaisesRegex(ValueError, message):
                    extract_payload(package, self.output)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_does_not_replace_an_existing_file(self):
        package = self.package(crx3({"a.exe": b"new"}))
        (self.output / "a.exe").write_bytes(b"old")
        with self.assertRaises(FileExistsError):
            extract_payload(package, self.output)
        self.assertEqual((self.output / "a.exe").read_bytes(), b"old")

    def test_carves_the_embedded_archive_out_of_an_installer(self):
        archive = seven_zip(b"packed streams" * 100_000)
        installer = self.work / "installer.exe"
        # The magic bytes alone, without a valid start header, are not an archive.
        installer.write_bytes(
            b"MZ" + SEVEN_ZIP_MAGIC + b"\x00" * 64 + archive + b"signature"
        )
        carved = self.output / "chrome.7z"
        carve_installer_archive(installer, carved)
        self.assertEqual(carved.read_bytes(), archive)

    def test_refuses_an_installer_without_exactly_one_whole_archive(self):
        archive = seven_zip(b"packed streams")
        for data, message in (
            (b"MZ" + b"\x00" * 64, "holds 0 7z archives"),
            (b"MZ" + archive + archive, "holds 2 7z archives"),
            (b"MZ" + archive[:-1], "truncated"),
            (b"MZ" + SEVEN_ZIP_MAGIC, "holds 0 7z archives"),
        ):
            with self.subTest(message=message):
                installer = self.work / "installer.exe"
                installer.write_bytes(data)
                with self.assertRaisesRegex(ValueError, message):
                    carve_installer_archive(installer, self.output / "chrome.7z")
                self.assertFalse((self.output / "chrome.7z").exists())


if __name__ == "__main__":
    unittest.main()
