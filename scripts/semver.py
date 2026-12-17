#!/usr/bin/env python3
"""Automatic SemVer derivation and Conventional Commits enforcement for vakhta.

Derives the project SemVer by left-folding Conventional Commits from the nearest
reachable `vX.Y.Z` git tag (or `.semver.toml` anchor) to HEAD.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ALLOWED_TYPES = frozenset(
    {
        "feat",
        "fix",
        "perf",
        "deps",
        "revert",
        "build",
        "chore",
        "ci",
        "docs",
        "refactor",
        "style",
        "test",
    }
)
MINOR_TYPES = frozenset({"feat"})
PATCH_TYPES = frozenset({"fix", "perf", "deps", "revert"})
NOOP_TYPES = frozenset({"build", "chore", "ci", "docs", "refactor", "style", "test"})

MAX_HEADER_LENGTH = 100

HEADER_RE = re.compile(
    r"^(?P<type>[a-z]+)"
    r"(?:\((?P<scope>[a-z0-9][a-z0-9._/-]*(?:,[a-z0-9][a-z0-9._/-]*)*)\))?"
    r"(?P<bang>!)?"
    r": (?P<desc>\S.*)$"
)
AUTOSQUASH_RE = re.compile(r"^(?:fixup|squash|amend)! \S")
BREAKING_FOOTER_RE = re.compile(r"^BREAKING[ -]CHANGE:\s+\S")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
TAG_SEMVER_RE = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SCISSORS_LINE = "# ------------------------ >8 ------------------------"


@dataclass(frozen=True, order=True)
class SemVer:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, value: str) -> SemVer:
        match = SEMVER_RE.match(value.strip())
        if not match:
            raise ValueError(f"invalid SemVer {value!r}; expected MAJOR.MINOR.PATCH")
        return cls(int(match.group(1)), int(match.group(2)), int(match.group(3)))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def android_version_code(self) -> int:
        return self.major * 1_000_000 + self.minor * 1_000 + self.patch

    def bump(self, kind: str) -> SemVer:
        if kind == "breaking":
            if self.major == 0:
                return SemVer(0, self.minor + 1, 0)
            return SemVer(self.major + 1, 0, 0)
        if kind == "minor":
            return SemVer(self.major, self.minor + 1, 0)
        if kind == "patch":
            return SemVer(self.major, self.minor, self.patch + 1)
        if kind == "none":
            return self
        raise ValueError(f"unknown bump kind {kind!r}")


@dataclass(frozen=True)
class ParsedCommit:
    commit_type: str
    scope: str | None
    description: str
    breaking: bool
    is_autosquash: bool = False

    @property
    def bump_kind(self) -> str:
        if self.breaking:
            return "breaking"
        if self.commit_type in MINOR_TYPES:
            return "minor"
        if self.commit_type in PATCH_TYPES:
            return "patch"
        return "none"


@dataclass(frozen=True)
class Anchor:
    commit: str
    version: SemVer
    source: str


def run_git(
    repo: Path, args: list[str], *, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        check=check,
    )


def find_repo_root(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        check=False,
        text=True,
        capture_output=True,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return Path(proc.stdout.strip()).resolve()
    return Path.cwd().resolve()


def strip_git_commit_comments(raw: str) -> str:
    lines: list[str] = []
    for line in raw.splitlines():
        if line == SCISSORS_LINE or line.startswith("# ------------------------ >8"):
            break
        if line.startswith("#"):
            continue
        lines.append(line)
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def parse_commit_message(
    raw: str, *, allow_autosquash: bool = False
) -> tuple[ParsedCommit | None, list[str]]:
    cleaned = strip_git_commit_comments(raw)
    if not cleaned:
        return None, ["commit message is empty"]

    lines = cleaned.splitlines()
    header = lines[0]

    if AUTOSQUASH_RE.match(header):
        if allow_autosquash:
            return ParsedCommit("chore", None, header, False, is_autosquash=True), []
        return None, [
            f"autosquash commit {header!r} must be squashed before pushing or versioning"
        ]

    errors: list[str] = []
    if len(header) > MAX_HEADER_LENGTH:
        errors.append(
            f"header length is {len(header)} chars (max {MAX_HEADER_LENGTH}): {header!r}"
        )

    match = HEADER_RE.match(header)
    if not match:
        errors.append(
            "header must follow Conventional Commits: <type>[(<scope>)][!]: <description> "
            f"(allowed types: {', '.join(sorted(ALLOWED_TYPES))})"
        )
        return None, errors

    commit_type = match.group("type")
    scope = match.group("scope")
    bang = bool(match.group("bang"))
    description = match.group("desc")

    if commit_type not in ALLOWED_TYPES:
        errors.append(
            f"unknown commit type {commit_type!r}; allowed: {', '.join(sorted(ALLOWED_TYPES))}"
        )

    if description.endswith("."):
        errors.append("header description must not end with a trailing period")

    if len(lines) > 1 and lines[1].strip() != "":
        errors.append(
            "second line of commit message must be blank (separate header from body)"
        )

    has_breaking_footer = False
    if len(lines) > 2:
        for line in lines[2:]:
            if BREAKING_FOOTER_RE.match(line):
                has_breaking_footer = True
                break

    if errors:
        return None, errors

    return (
        ParsedCommit(
            commit_type=commit_type,
            scope=scope,
            description=description,
            breaking=bang or has_breaking_footer,
        ),
        [],
    )


def load_semver_config(repo: Path) -> tuple[SemVer, str | None]:
    cfg_path = repo / ".semver.toml"
    if not cfg_path.is_file():
        raise FileNotFoundError(f"missing {cfg_path}")
    with cfg_path.open("rb") as f:
        data = tomllib.load(f)
    base_version = SemVer.parse(str(data["base_version"]))
    anchor_commit = data.get("anchor_commit")
    if anchor_commit is not None:
        anchor_commit = str(anchor_commit).strip() or None
    return base_version, anchor_commit


def is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    proc = run_git(
        repo, ["merge-base", "--is-ancestor", ancestor, descendant], check=False
    )
    return proc.returncode == 0


def commit_distance(repo: Path, base: str, head: str) -> int | None:
    if not is_ancestor(repo, base, head):
        return None
    proc = run_git(
        repo, ["rev-list", "--first-parent", "--count", f"{base}..{head}"], check=False
    )
    if proc.returncode != 0:
        return None
    return int(proc.stdout.strip())


def resolve_anchor(repo: Path, rev: str) -> Anchor | None:
    base_version, anchor_commit = load_semver_config(repo)
    candidates: list[tuple[int, int, SemVer, str, str]] = []

    if anchor_commit:
        resolved = run_git(
            repo, ["rev-parse", "--verify", f"{anchor_commit}^{{commit}}"], check=False
        )
        if resolved.returncode == 0:
            full_sha = resolved.stdout.strip()
            dist = commit_distance(repo, full_sha, rev)
            if dist is not None:
                candidates.append((dist, 1, base_version, full_sha, ".semver.toml"))

    tag_proc = run_git(repo, ["tag", "--merged", rev, "--list", "v*"], check=False)
    if tag_proc.returncode == 0:
        for tag in tag_proc.stdout.splitlines():
            tag = tag.strip()
            match = TAG_SEMVER_RE.match(tag)
            if not match:
                continue
            tag_ver = SemVer(
                int(match.group(1)), int(match.group(2)), int(match.group(3))
            )
            sha_proc = run_git(
                repo, ["rev-parse", "--verify", f"{tag}^{{commit}}"], check=False
            )
            if sha_proc.returncode != 0:
                continue
            full_sha = sha_proc.stdout.strip()
            dist = commit_distance(repo, full_sha, rev)
            if dist is not None:
                candidates.append((dist, 0, tag_ver, full_sha, f"tag:{tag}"))

    if not candidates:
        return None

    # Prefer smallest distance; on ties prefer tag over config, then highest SemVer.
    candidates.sort(
        key=lambda item: (
            item[0],
            item[1],
            -item[2].major,
            -item[2].minor,
            -item[2].patch,
        )
    )
    _, _, best_ver, best_sha, best_src = candidates[0]
    return Anchor(commit=best_sha, version=best_ver, source=best_src)


def get_commit_message(repo: Path, sha: str) -> str:
    return run_git(repo, ["log", "-1", "--format=%B", sha]).stdout


def list_first_parent_commits(repo: Path, base: str, head: str) -> list[str]:
    proc = run_git(repo, ["rev-list", "--first-parent", "--reverse", f"{base}..{head}"])
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def fold_version(
    repo: Path,
    rev: str = "HEAD",
    *,
    strict: bool = True,
    fallback_anchor: bool = False,
) -> tuple[SemVer, Anchor | None, list[tuple[str, str, SemVer]]]:
    base_version, _ = load_semver_config(repo)
    anchor = resolve_anchor(repo, rev)
    if anchor is None:
        if fallback_anchor:
            return base_version, None, []
        raise RuntimeError(
            "no reachable vX.Y.Z tag or .semver.toml anchor_commit found in git history "
            "(is this a shallow clone or a commit before anchor_commit?)"
        )

    commits = list_first_parent_commits(repo, anchor.commit, rev)
    current = anchor.version
    steps: list[tuple[str, str, SemVer]] = []

    for sha in commits:
        msg = get_commit_message(repo, sha)
        parsed, errors = parse_commit_message(msg, allow_autosquash=False)
        if errors or parsed is None:
            if strict:
                header = (msg.splitlines() or [""])[0]
                raise ValueError(
                    f"commit {sha[:8]} ({header!r}) failed Conventional Commits validation:\n  - "
                    + "\n  - ".join(errors)
                )
            continue
        current = current.bump(parsed.bump_kind)
        header = strip_git_commit_comments(msg).splitlines()[0]
        steps.append((sha, header, current))

    return current, anchor, steps


def cmd_version(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    rev_proc = run_git(
        repo, ["rev-parse", "--verify", f"{args.rev}^{{commit}}"], check=False
    )
    if rev_proc.returncode != 0:
        if args.fallback_anchor:
            base_version, _ = load_semver_config(repo)
            if args.json:
                print(
                    json.dumps(
                        {
                            "version": str(base_version),
                            "androidVersionCode": base_version.android_version_code,
                            "revision": "unknown",
                            "shortRevision": "unknown",
                            "dirty": False,
                            "anchorCommit": None,
                            "anchorVersion": str(base_version),
                            "commitsSinceAnchor": 0,
                        }
                    )
                )
            elif args.android_version_code:
                print(base_version.android_version_code)
            else:
                print(base_version)
            return 0
        print(f"error: could not resolve git revision {args.rev!r}", file=sys.stderr)
        return 1

    full_rev = rev_proc.stdout.strip()
    short_rev = run_git(repo, ["rev-parse", "--short=7", full_rev]).stdout.strip()
    dirty = bool(run_git(repo, ["status", "--porcelain"], check=False).stdout.strip())

    try:
        version, anchor, steps = fold_version(
            repo,
            full_rev,
            strict=not args.lenient,
            fallback_anchor=args.fallback_anchor,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "version": str(version),
                    "androidVersionCode": version.android_version_code,
                    "revision": full_rev,
                    "shortRevision": short_rev,
                    "dirty": dirty,
                    "anchorCommit": anchor.commit if anchor else None,
                    "anchorVersion": str(anchor.version) if anchor else None,
                    "anchorSource": anchor.source if anchor else None,
                    "commitsSinceAnchor": len(steps),
                }
            )
        )
    elif args.android_version_code:
        print(version.android_version_code)
    elif args.explain:
        if anchor:
            print(f"{anchor.commit[:8]}  anchor ({anchor.source}) -> {anchor.version}")
        for sha, header, ver in steps:
            print(f"{sha[:8]}  {ver}  {header}")
        print(
            f"Version: {version} (androidCode={version.android_version_code}, "
            f"{short_rev}{'-dirty' if dirty else ''})"
        )
    else:
        print(version)
    return 0


def cmd_lint_msg(args: argparse.Namespace) -> int:
    msg_path = Path(args.file)
    raw = msg_path.read_text(encoding="utf-8")
    parsed, errors = parse_commit_message(raw, allow_autosquash=args.allow_autosquash)

    if errors or parsed is None:
        print("error: invalid commit message:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        print(
            "\nExpected Conventional Commits format:\n"
            "  <type>[(<scope>)][!]: <short imperative summary>\n\n"
            f"Allowed types: {', '.join(sorted(ALLOWED_TYPES))}\n"
            "Examples:\n"
            "  feat(android): add speaker and microphone audio bridge\n"
            "  fix(relay): return no-store on snapshot metadata\n"
            "  feat(api)!: remove legacy grant endpoint\n",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_check_range(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    head_sha = run_git(
        repo, ["rev-parse", "--verify", f"{args.to}^{{commit}}"]
    ).stdout.strip()

    if args.from_ref:
        base_sha = run_git(
            repo, ["rev-parse", "--verify", f"{args.from_ref}^{{commit}}"]
        ).stdout.strip()
        anchor_ver: SemVer | None = None
    else:
        anchor = resolve_anchor(repo, head_sha)
        if anchor is None:
            print(
                "error: no reachable vX.Y.Z tag or .semver.toml anchor_commit found",
                file=sys.stderr,
            )
            return 1
        base_sha = anchor.commit
        anchor_ver = anchor.version

    commits = list_first_parent_commits(repo, base_sha, head_sha)
    all_errors: list[str] = []
    current_ver = anchor_ver

    for sha in commits:
        msg = get_commit_message(repo, sha)
        parsed, errors = parse_commit_message(msg, allow_autosquash=False)
        if errors or parsed is None:
            header = (msg.splitlines() or [""])[0]
            all_errors.append(
                f"commit {sha[:8]} ({header!r}):\n  - " + "\n  - ".join(errors)
            )
            continue
        if current_ver is not None:
            current_ver = current_ver.bump(parsed.bump_kind)

    if all_errors:
        print("error: commit history versioning validation failed:", file=sys.stderr)
        for err in all_errors:
            print(f"\n{err}", file=sys.stderr)
        return 1

    if current_ver is not None:
        print(
            f"OK: validated {len(commits)} commit(s) from {base_sha[:8]}..{head_sha[:8]} "
            f"-> version {current_ver} (androidCode={current_ver.android_version_code})"
        )
    else:
        print(
            f"OK: validated {len(commits)} commit(s) from {base_sha[:8]}..{head_sha[:8]}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Derive SemVer from Conventional Commits for vakhta."
    )
    parser.add_argument(
        "--repo", help="Path to git repository (default: git top-level)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser(
        "version", help="Compute SemVer by folding commits since anchor/tag"
    )
    p_ver.add_argument(
        "--rev", default="HEAD", help="Git revision to fold up to (default: HEAD)"
    )
    p_ver.add_argument(
        "--json", action="store_true", help="Emit structured JSON output"
    )
    p_ver.add_argument(
        "--android-version-code",
        action="store_true",
        help="Emit monotonic Android versionCode derived from SemVer",
    )
    p_ver.add_argument(
        "--explain", action="store_true", help="Print each folded commit transition"
    )
    p_ver.add_argument(
        "--lenient",
        action="store_true",
        help="Ignore malformed commits instead of failing",
    )
    p_ver.add_argument(
        "--fallback-anchor",
        action="store_true",
        help="Return base_version from .semver.toml if git history/anchor is unavailable",
    )
    p_ver.set_defaults(func=cmd_version)

    p_lint = sub.add_parser("lint-msg", help="Validate a single commit message file")
    p_lint.add_argument(
        "file", help="Path to commit message file (e.g. .git/COMMIT_EDITMSG)"
    )
    p_lint.add_argument(
        "--allow-autosquash",
        action="store_true",
        help="Allow fixup!/squash!/amend! messages during local commit-msg hook",
    )
    p_lint.set_defaults(func=cmd_lint_msg)

    p_range = sub.add_parser(
        "check-range",
        help="Validate commit messages across history since anchor/tag",
    )
    p_range.add_argument(
        "--from", dest="from_ref", help="Start ref (default: resolved semver anchor)"
    )
    p_range.add_argument("--to", default="HEAD", help="End ref (default: HEAD)")
    p_range.set_defaults(func=cmd_check_range)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
