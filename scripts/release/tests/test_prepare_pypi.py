import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
            candidates, expected = self.candidate(path)
            prepare.stage_distributions(candidates, path / "dist", "a" * 40)
            self.assertEqual(
                {
                    entry.name: prepare.digest(entry)
                    for entry in (path / "dist").iterdir()
                },
                expected,
            )

    def test_rejects_a_different_revision_or_release_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            candidates, _ = self.candidate(path)
            for revision, version in (("b" * 40, None), ("a" * 40, "0.7.1")):
                with self.assertRaisesRegex(ValueError, "receipt differs"):
                    prepare.stage_distributions(
                        candidates, path / "dist", revision, version
                    )
            self.assertFalse((path / "dist").exists())

    def test_rejects_a_missing_or_extra_distribution(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            candidates, _ = self.candidate(path)
            (candidates / "extra.whl").write_bytes(b"unverified")
            with self.assertRaisesRegex(ValueError, "one wheel per supported target"):
                prepare.stage_distributions(candidates, path / "dist", "a" * 40)

    def test_rejects_a_distribution_changed_after_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            candidates, _ = self.candidate(path)
            (candidates / "phantom_http-0.7.0.tar.gz").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "candidate bytes differ"):
                prepare.stage_distributions(candidates, path / "dist", "a" * 40)

    def candidate(self, path):
        candidates = path / "candidates"
        candidates.mkdir()
        payload = b"verified candidate"
        sdist = "phantom_http-0.7.0.tar.gz"
        (candidates / sdist).write_bytes(payload)
        digest = prepare.digest(candidates / sdist)
        revision = "a" * 40
        source = {"source_revision": revision, "archive_sha256": digest}
        names = [sdist]
        for target, platform in prepare.PLATFORM_TAGS.items():
            if target.endswith("apple-darwin"):
                platform = "macosx_11_0_" + (
                    "arm64" if "aarch64" in target else "x86_64"
                )
            names.append(f"phantom_http-0.7.0-cp310-abi3-{platform}.whl")
            (candidates / names[-1]).write_bytes(payload)
        (candidates / "SHA256SUMS").write_bytes(b"")
        (candidates / "verification.json").write_text(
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
                        for target in prepare.PLATFORM_TAGS
                    ],
                }
            )
        )
        return candidates, dict.fromkeys(names, digest)


if __name__ == "__main__":
    unittest.main()
