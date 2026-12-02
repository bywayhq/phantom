import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

RELEASE = Path(__file__).parents[1]
with patch.object(sys, "path", [str(RELEASE), *sys.path]):
    spec = importlib.util.spec_from_file_location(
        "prepare_pypi", RELEASE / "prepare_pypi.py"
    )
    prepare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prepare)


class PreparePyPI(unittest.TestCase):
    def test_only_verified_payloads_are_staged(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            archive, expected = self.candidate(path)
            prepare.stage_distributions(archive, path / "dist", "0.7.0", "a" * 40)
            self.assertEqual(
                {
                    entry.name: prepare.digest(entry)
                    for entry in (path / "dist").iterdir()
                },
                expected,
            )

    def test_rejects_a_different_release_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            archive, _ = self.candidate(path)
            with self.assertRaisesRegex(ValueError, "receipt differs"):
                prepare.stage_distributions(archive, path / "dist", "0.7.0", "b" * 40)
            self.assertFalse((path / "dist").exists())

    def test_rejects_a_distribution_changed_after_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            archive, _ = self.candidate(path, source_payload=b"changed")
            with self.assertRaisesRegex(ValueError, "candidate bytes differ"):
                prepare.stage_distributions(archive, path / "dist", "0.7.0", "a" * 40)

    def candidate(self, path, source_payload=None):
        payload = path / "fixture"
        payload.write_bytes(b"verified candidate")
        digest = prepare.digest(payload)
        revision = "a" * 40
        source = {"source_revision": revision, "archive_sha256": digest}
        sdist = "phantom_http-0.7.0.tar.gz"
        wheels = {
            target: f"phantom_http-0.7.0-cp310-abi3-{value}.whl"
            for target, value in prepare.PLATFORM_TAGS.items()
        }
        archive = path / "candidate.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr(sdist, source_payload or payload.read_bytes())
            for name in wheels.values():
                bundle.write(payload, name)
            bundle.writestr("SHA256SUMS", "")
            bundle.writestr(
                "verification.json",
                json.dumps(
                    {
                        "source": source,
                        "consumers": [
                            {
                                "target": target,
                                "source_revision": revision,
                                "source_distribution": source,
                                "installation": {"version": "0.7.0"},
                                "wheel_sha256": digest,
                            }
                            for target in wheels
                        ],
                    }
                ),
            )
        return archive, dict.fromkeys([sdist, *wheels.values()], digest)
