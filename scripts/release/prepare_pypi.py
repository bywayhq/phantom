#!/usr/bin/env python3
"""Stage the verified Python registry distributions for a signed public release."""

import argparse
import re
import shutil
from pathlib import Path
from zipfile import ZipFile

from promote_prebuilds import (
    MAX_ARCHIVE,
    MAX_RECEIPT,
    SHA1,
    GitHub,
    checked_run,
    decode_json,
    digest,
    positive_id,
    require,
)

CANDIDATE = "phantom-python-registry-candidates"
PLATFORM_TAGS = {
    "aarch64-apple-darwin": "macosx_11_0_arm64",
    "x86_64-pc-windows-msvc": "win_amd64",
    "x86_64-unknown-linux-gnu": "manylinux_2_28_x86_64",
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


def stage_distributions(archive, output, version, revision):
    sdist = f"phantom_http-{version}.tar.gz"
    wheels = {
        target: f"phantom_http-{version}-cp310-abi3-{platform}.whl"
        for target, platform in PLATFORM_TAGS.items()
    }
    expected = {sdist, *wheels.values(), "verification.json", "SHA256SUMS"}
    with ZipFile(archive) as bundle:
        require(
            len(bundle.namelist()) == len(expected)
            and set(bundle.namelist()) == expected,
            "expected one source archive and the three supported wheels",
        )
        require(
            bundle.getinfo("verification.json").file_size <= MAX_RECEIPT,
            "oversized receipt",
        )
        receipt = decode_json(bundle.read("verification.json"))
        source = receipt["source"]
        consumers = {row["target"]: row for row in receipt["consumers"]}
        require(
            source["source_revision"] == revision
            and len(receipt["consumers"]) == len(wheels)
            and set(consumers) == set(wheels),
            "candidate receipt differs from the signed release",
        )
        hashes = {sdist: source["archive_sha256"]}
        for target, filename in wheels.items():
            consumer = consumers[target]
            require(
                consumer["source_revision"] == revision
                and consumer["source_distribution"] == source
                and consumer["installation"]["version"] == version,
                f"wheel receipt differs from the signed release for {target}",
            )
            hashes[filename] = consumer["wheel_sha256"]
        output.mkdir()
        for filename, sha256 in hashes.items():
            require(
                0 < bundle.getinfo(filename).file_size <= MAX_ARCHIVE,
                "invalid distribution size",
            )
            path = output / filename
            with bundle.open(filename) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            require(digest(path) == sha256, f"candidate bytes differ for {filename}")
            print(f"{sha256}  {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--candidate-run", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    api = GitHub(args.output / "logs")
    revision = release_commit(api, args.tag)
    run, _ = checked_run(api, "python", positive_id(args.candidate_run), revision)
    require(run["head_branch"] == "main", "candidate must be dispatched on main")
    matches = api.api(f"actions/runs/{run['id']}/artifacts?name={CANDIDATE}")[
        "artifacts"
    ]
    require(
        len(matches) == 1 and matches[0]["name"] == CANDIDATE,
        "missing registry candidate",
    )
    artifact = matches[0]
    owner = artifact["workflow_run"]
    require(
        artifact["expired"] is False
        and 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE
        and owner["id"] == run["id"]
        and owner["head_sha"] == revision
        and owner["repository_id"] == run["repository"]["id"]
        and owner["head_repository_id"] == run["repository"]["id"],
        "registry candidate artifact identity differs",
    )
    archive = args.output / "candidate.zip"
    api.download(artifact, archive)
    stage_distributions(archive, args.output / "dist", args.tag[1:], revision)


if __name__ == "__main__":
    main()
