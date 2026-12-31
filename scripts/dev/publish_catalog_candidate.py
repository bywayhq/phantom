"""Publish a verified catalog candidate once as a human-reviewed draft."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

from .catalog_candidate import CATALOG, document, selector_target

FIXTURES = Path("fixtures/snapshots/catalog")
GENERATED = Path("crates/phantom-profile/src/catalog")
CHANGED = (
    Path("CHANGELOG.md"),
    CATALOG / "profiles.json",
    CATALOG / "request-templates.json",
    CATALOG / "client-hints-components.json",
    *(
        GENERATED / name
        for name in (
            "generated.rs",
            "browser_profiles.rs",
            "connection_profile_definitions.rs",
            "request_template_definitions.rs",
            "client_hints_components.rs",
        )
    ),
)
COMPARISON = {
    "peer_snapshot": "peer-snapshot.txt",
    "resolved_profile": "resolved-profile.json",
}
AUTH = ("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")


def run(*arguments):
    return subprocess.check_output(list(arguments), text=True, encoding="utf-8").strip()


def existing_pr(branch, repository):
    matches = json.loads(
        run(
            "gh",
            "pr",
            "list",
            "--repo",
            repository,
            "--state",
            "all",
            "--head",
            branch,
            "--limit",
            "5",
            "--json",
            "url,isCrossRepository",
        )
    )
    return next(
        (item["url"] for item in matches if not item["isCrossRepository"]), None
    )


def checked(directory):
    """Read a plan and its verification; refuse all but a matching new row."""
    plan, _ = document(directory / "plan.json")
    verification, _ = document(directory / "verification.json")
    key = plan["evidence_key"]
    if not re.fullmatch(r"[a-f0-9]{64}", key):
        raise ValueError("invalid catalog evidence identity")
    if plan["action"] != "add":
        raise ValueError("only a new catalog row can be published")
    if (
        verification["status"] != "match"
        or verification["candidate_id"] != plan["id"]
        or verification["evidence_key"] != key
    ):
        raise ValueError(
            "compiled candidate did not pass the controlled peer comparison"
        )
    return plan, verification


def checked_receipt(directory, plan, verification):
    """Check the staged receipt and the comparison files against the plan."""
    retained = FIXTURES / plan["evidence_key"]
    receipt, _ = document(retained / "candidate.json")
    if receipt != plan:
        raise ValueError("plan differs from retained candidate")
    for key_name, filename in COMPARISON.items():
        digest = hashlib.sha256((directory / filename).read_bytes()).hexdigest()
        if verification[key_name]["sha256"] != digest:
            raise ValueError(f"{filename} digest differs from verification")
    return retained, receipt


def retain(directory, plan, repository):
    """Put the comparison and a guide beside a staged candidate's evidence."""
    retained = FIXTURES / plan["evidence_key"]
    target = selector_target(plan["selector"])
    shutil.copyfile(directory / "verification.json", retained / "verification.json")
    for filename in COMPARISON.values():
        shutil.copyfile(directory / filename, retained / filename)
    source = plan.get("source") or {}
    run_id = str(source.get("run_id", ""))
    capture_run = (
        f"[Hosted capture](https://github.com/{repository}/actions/runs/{run_id}). "
        f"To repeat its workflow inputs, run `gh run rerun {run_id} --repo {repository}`.\n\n"
        if re.fullmatch(r"[0-9]+", run_id)
        else ""
    )
    (retained / "README.md").write_text(
        f"# {target.browser.name} {plan['build']} on {target.platform.label}\n\n"
        "The [probe report](report.json) identifies the browser executable, "
        "runner and sample digests. The [capture manifest](matrix.json) records "
        "the launch settings.\n\n"
        f"{capture_run}"
        "From the repository root, install the Python wheel built from this "
        "catalog and the dependencies in `scripts/requirements.txt`. Compare "
        "the installed profile against the three retained browser samples.\n\n"
        "```sh\n"
        "python -m scripts.dev.verify_catalog_candidate \\\n"
        f"  {retained.as_posix()}/report.json \\\n"
        "  target/catalog-verification\n"
        "```\n",
        encoding="utf-8",
        newline="\n",
    )
    return retained


def publish(directory, base, repository):
    plan, verification = checked(directory)
    key = plan["evidence_key"]
    branch = f"automation/catalog/{key}"
    if duplicate := existing_pr(branch, repository):
        return duplicate

    retained, receipt = checked_receipt(directory, plan, verification)
    target = selector_target(plan["selector"])
    browser, platform = target.browser.name, target.platform
    verification_path = retained / "verification.json"
    ref = f"refs/heads/{branch}"
    if run("git", *AUTH, "ls-remote", "--heads", "origin", ref):
        run("git", *AUTH, "fetch", "--no-tags", "origin", ref)
        commit = run("git", "rev-parse", "FETCH_HEAD")
        remote_receipt = run(
            "git", "show", f"{commit}:{retained.as_posix()}/candidate.json"
        )
        if json.loads(remote_receipt) != receipt:
            raise ValueError("the candidate branch contains different evidence")
        remote_verification = json.loads(
            run("git", "show", f"{commit}:{verification_path.as_posix()}")
        )
        if (
            remote_verification["status"] != "match"
            or remote_verification["evidence_key"] != key
            or remote_verification["resolved_profile"]
            != verification["resolved_profile"]
        ):
            raise ValueError(
                "the existing candidate branch has a different comparison receipt"
            )
    else:
        retain(directory, plan, repository)
        run("git", "add", "--", *map(str, CHANGED), str(retained))
        run(
            "git",
            "-c",
            "user.name=github-actions[bot]",
            "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit",
            "-m",
            f"feat(profile): add observed {browser} {plan['build']} for {platform.name}",
        )
        run("git", *AUTH, "push", "origin", f"HEAD:{ref}")
        commit = run("git", "rev-parse", "HEAD")
    if duplicate := existing_pr(branch, repository):
        return duplicate
    body = directory / "draft.md"
    evidence = f"https://github.com/{repository}/blob/{commit}/{retained.as_posix()}"
    body.write_text(
        "## Summary\n\n"
        "```text\n"
        f"{browser} capture → fixture and catalog declarations → compiled client → controlled peer\n"
        "```\n\n"
        f"Changed {', '.join(plan['changed'])}. Reused {', '.join(plan['reused'])}.\n\n"
        f"Unresolved layers and contexts are recorded in [{plan['selector']} provenance]({evidence}/candidate.json).\n\n"
        "## Evidence\n\n"
        f"- [Capture provenance and reproduction]({evidence}/README.md)\n"
        f"- [Browser capture and per-layer replay]({evidence}/report.json)\n"
        f"- [Compiled candidate comparison]({evidence}/verification.json)\n"
        f"- [Exact resolved profile]({evidence}/resolved-profile.json)\n\n"
        "## Merge risk\n\n"
        "The change adds one fixed selector and can be reverted as a single commit. "
        "Review the unresolved behavior and the repository's required CI before merging.\n",
        encoding="utf-8",
    )
    return run(
        "gh",
        "pr",
        "create",
        "--repo",
        repository,
        "--base",
        base,
        "--head",
        branch,
        "--draft",
        "--body-file",
        str(body),
        "--title",
        f"feat(profile): add {browser} {plan['build']} for {platform.label}",
    )


def attached_ci(url, repository):
    head = json.loads(
        run(
            "gh",
            "pr",
            "view",
            url,
            "--json",
            "headRefName,headRefOid",
        )
    )
    for attempt in range(10):
        runs = json.loads(
            run(
                "gh",
                "run",
                "list",
                "--repo",
                repository,
                "--event",
                "pull_request",
                "--workflow",
                "ci.yml",
                "--branch",
                head["headRefName"],
                "--commit",
                head["headRefOid"],
                "--limit",
                "1",
                "--json",
                "url",
            )
        )
        if runs:
            return runs[0]["url"]
        if attempt < 9:
            time.sleep(6)
    raise ValueError(f"the required CI workflow is not attached to {url}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verification", type=Path)
    parser.add_argument("base")
    parser.add_argument("repository")
    parser.add_argument(
        "--retain-only",
        action="store_true",
        help="write the comparison and guide beside the staged evidence, "
        "without a commit, a push or a draft",
    )
    args = parser.parse_args()
    try:
        if args.retain_only:
            plan, verification = checked(args.verification)
            checked_receipt(args.verification, plan, verification)
            print(retain(args.verification, plan, args.repository))
            return
        url = publish(args.verification, args.base, args.repository)
        print(url, flush=True)
        print(attached_ci(url, args.repository))
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
