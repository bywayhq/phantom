#!/usr/bin/env python3
"""Stage the Python distributions verified by this workflow run; never upload.

With --tag, first require a public release whose signed tag names --revision.
"""

import argparse
import re
import shutil
from pathlib import Path

from promote_prebuilds import (
    MAX_ARCHIVE,
    MAX_RECEIPT,
    SHA1,
    GitHub,
    decode_json,
    digest,
    require,
)

PLATFORM_TAGS = {
    "x86_64-pc-windows-msvc": "win_amd64",
    "x86_64-unknown-linux-gnu": "manylinux_2_28_x86_64",
    "aarch64-unknown-linux-gnu": "manylinux_2_28_aarch64",
    "x86_64-unknown-linux-musl": "musllinux_1_2_x86_64",
    "aarch64-unknown-linux-musl": "musllinux_1_2_aarch64",
    "aarch64-apple-darwin": r"macosx_[0-9]+_[0-9]+_arm64",
    "x86_64-apple-darwin": r"macosx_[0-9]+_[0-9]+_x86_64",
}


def release_commit(api, tag):
    require(
        re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag),
        "select a stable vX.Y.Z Release tag",
    )
    release = api.api(f"releases/tags/{tag}")
    require(
        release["tag_name"] == tag and release["draft"] is False,
        "release is not public",
    )
    ref = api.api(f"git/ref/tags/{tag}")["object"]
    require(
        ref["type"] == "tag" and SHA1.fullmatch(ref["sha"]), "expected an annotated tag"
    )
    signed = api.api(f"git/tags/{ref['sha']}")
    revision = signed["object"]["sha"]
    require(
        signed["tag"] == tag
        and signed["verification"]["verified"] is True
        and signed["object"]["type"] == "commit"
        and SHA1.fullmatch(revision),
        "release tag does not name a verified commit",
    )
    return revision


def stage_distributions(candidates, output, revision, version=None):
    """Copy exactly the source archive and one wheel per target into output."""
    receipt_path = candidates / "verification.json"
    require(receipt_path.stat().st_size <= MAX_RECEIPT, "oversized receipt")
    receipt = decode_json(receipt_path.read_bytes())
    source = receipt["source"]
    consumers = {row["target"]: row for row in receipt["consumers"]}
    require(
        source["source_revision"] == revision
        and len(receipt["consumers"]) == len(PLATFORM_TAGS)
        and set(consumers) == set(PLATFORM_TAGS),
        "candidate receipt differs from the selected source",
    )
    if version is None:
        version = consumers["x86_64-unknown-linux-gnu"]["installation"]["version"]
    names = [path.name for path in candidates.iterdir()]
    sdist = f"phantom_http-{version}.tar.gz"
    hashes = {sdist: source["archive_sha256"]}
    for target, platform in PLATFORM_TAGS.items():
        consumer = consumers[target]
        require(
            consumer["source_revision"] == revision
            and consumer["source_distribution"] == source
            and consumer["installation"]["version"] == version,
            f"wheel receipt differs from the selected source for {target}",
        )
        pattern = rf"phantom_http-{re.escape(version)}-cp310-abi3-{platform}\.whl"
        matches = [name for name in names if re.fullmatch(pattern, name)]
        require(len(matches) == 1, f"expected one wheel for {target}")
        hashes[matches[0]] = consumer["wheel_sha256"]
    require(
        sorted(names) == sorted([*hashes, "verification.json", "SHA256SUMS"]),
        "expected one source archive and one wheel per supported target",
    )
    output.mkdir(parents=True)
    for filename, sha256 in hashes.items():
        path = candidates / filename
        require(
            path.is_file()
            and not path.is_symlink()
            and 0 < path.stat().st_size <= MAX_ARCHIVE,
            "invalid distribution file",
        )
        shutil.copyfile(path, output / filename)
        require(
            digest(output / filename) == sha256,
            f"candidate bytes differ for {filename}",
        )
        print(f"{sha256}  {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--tag")
    parser.add_argument("--distributions", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    version = None
    if args.tag:
        api = GitHub(args.output / "logs")
        require(
            release_commit(api, args.tag) == args.revision,
            "this run does not build the signed release commit",
        )
        version = args.tag[1:]
    if args.distributions:
        stage_distributions(
            args.distributions, args.output / "dist", args.revision, version
        )


if __name__ == "__main__":
    main()
