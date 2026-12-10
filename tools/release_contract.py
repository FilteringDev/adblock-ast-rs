#!/usr/bin/env python3
"""Validate development metadata and stage an exact crates.io release tag."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]

NAME = "adblock-ast"
DEV = "0.0.0-dev"
REPOSITORY = "FilteringDev/adblock-ast-rs"
LOCKFILES = ("Cargo.lock",)
METADATA = ("Cargo.toml", *LOCKFILES)
CANONICAL_ORIGINS = {
    f"https://github.com/{REPOSITORY}.git",
    f"https://github.com/{REPOSITORY}",
    f"git@github.com:{REPOSITORY}.git",
}
MAX_ARCHIVE_BYTES = 10_000_000
MAX_UNPACKED_BYTES = 64 * 1024 * 1024
MAX_RELEASE_NOTES_BYTES = 32 * 1024

STABLE = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z"
)
BETA = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)-beta\.[1-9][0-9]*\Z"
)
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def release_section(version: str, changelog: str) -> tuple[str, bool]:
    """Return normalized notes and whether a supported version is a prerelease."""

    if not (STABLE.fullmatch(version) or BETA.fullmatch(version)):
        raise ValueError(f"unsupported release version: {version}")
    expected = f"## {version}"
    lines = changelog.replace("\r\n", "\n").splitlines()
    matches = [index for index, line in enumerate(lines) if line == expected]
    if len(matches) != 1:
        raise ValueError(
            f"CHANGELOG.md must contain exactly one {expected!r} heading"
        )
    start = matches[0] + 1
    end = next(
        (index for index in range(start, len(lines)) if lines[index].startswith("## ")),
        len(lines),
    )
    body = "\n".join(lines[start:end]).strip("\n")
    if not body.strip():
        raise ValueError(f"changelog section {expected!r} is empty")
    if len(body.encode("utf-8")) >= MAX_RELEASE_NOTES_BYTES:
        raise ValueError("changelog section exceeds the 32 KiB release-notes limit")
    return body + "\n", "-beta." in version


def git(*arguments: str, root: Path | None = None) -> str:
    """Run Git in the selected checkout and return stripped standard output."""

    return subprocess.check_output(
        ["git", *arguments], cwd=root or ROOT, text=True
    ).strip()


def own_package(lockfile: str) -> dict:
    """Find the one local package entry in a Cargo lockfile."""

    packages = [
        item
        for item in tomllib.loads(lockfile).get("package", [])
        if item.get("name") == NAME and "source" not in item
    ]
    if len(packages) != 1:
        raise ValueError(f"expected exactly one local {NAME} package")
    return packages[0]


def check_metadata(read, version: str, publish: bool | list[str]) -> None:
    """Check package metadata at an exact revision or in a staged checkout."""

    for path in METADATA:
        try:
            content = read(path)
            if path == "Cargo.toml":
                package = tomllib.loads(content)["package"]
                actual = package.get("publish")
                if (
                    package.get("name") != NAME
                    or actual != publish
                    or type(actual) is not type(publish)
                ):
                    raise ValueError(
                        f"expected package {NAME} and publish = {publish!r}"
                    )
            else:
                package = own_package(content)
            if package.get("version") != version:
                raise ValueError(f"expected {NAME} version {version}")
        except (
            KeyError,
            OSError,
            subprocess.CalledProcessError,
            TypeError,
            ValueError,
        ) as error:
            raise ValueError(f"{path}: {error}") from error


def check_dev(revision: str, base: str | None = None) -> None:
    """Require development metadata in a revision and every incoming commit."""

    if not SHA.fullmatch(revision):
        raise ValueError("development check requires a full commit SHA")
    commits = [git("rev-parse", f"{revision}^{{commit}}")]
    if base is not None:
        if not SHA.fullmatch(base):
            raise ValueError("development check requires a full base commit SHA")
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", base, revision],
            cwd=ROOT,
            check=True,
        )
        commits.extend(
            sha
            for sha in git("rev-list", f"{base}..{revision}").splitlines()
            if sha != revision
        )
    for commit in commits:
        try:
            check_metadata(
                lambda path, sha=commit: git("show", f"{sha}:{path}"), DEV, False
            )
        except ValueError as error:
            raise ValueError(f"{commit}: {error}") from error


def validate(
    version: str, revision: str, *, local: bool = False
) -> tuple[str, bool]:
    """Validate the exact tag, revision, ancestry, and release notes."""

    if not (STABLE.fullmatch(version) or BETA.fullmatch(version)):
        raise ValueError("unsupported release version")
    if not SHA.fullmatch(revision):
        raise ValueError("release event must identify a full Git object SHA")
    tag = f"refs/tags/{version}"
    if local:
        if git("remote", "get-url", "origin") not in CANONICAL_ORIGINS:
            raise ValueError("local staging requires the canonical origin")
    elif (
        os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_REF") != tag
    ):
        raise ValueError(
            "release must run in the canonical repository from the exact tag ref"
        )
    commit = git("rev-parse", f"{tag}^{{commit}}")
    if git("rev-parse", "HEAD") != commit or git(
        "rev-parse", f"{revision}^{{commit}}"
    ) != commit:
        raise ValueError("tag commit, checkout, and release event revision differ")
    subprocess.run(
        [
            "git",
            "merge-base",
            "--is-ancestor",
            commit,
            "refs/remotes/origin/main",
        ],
        cwd=ROOT,
        check=True,
    )
    check_dev(commit)
    return release_section(version, git("show", f"{commit}:CHANGELOG.md"))


def patch_metadata(stage: Path, version: str) -> None:
    """Rewrite only the local package metadata in a detached worktree."""

    for path in METADATA:
        file = stage / path
        content = file.read_text()
        sections = re.split(r"(?m)(?=^\[\[?package\]\]?$)", content)
        matches = [
            index
            for index, section in enumerate(sections)
            if section.startswith("[package]\n")
            or (
                section.startswith("[[package]]\n")
                and f'name = "{NAME}"\n' in section
                and not re.search(r"(?m)^source\s*=", section)
            )
        ]
        if len(matches) != 1:
            raise ValueError(f"{path}: cannot locate the local package section")
        index = matches[0]
        old = sections[index]
        new, versions = re.subn(
            rf'^version = "{re.escape(DEV)}"$',
            f'version = "{version}"',
            old,
            flags=re.MULTILINE,
        )
        if path == "Cargo.toml":
            new, publish = re.subn(
                r"^publish = false$",
                'publish = ["crates-io"]',
                new,
                flags=re.MULTILINE,
            )
            if publish != 1:
                raise ValueError(f"{path}: cannot locate publish = false")
        if versions != 1:
            raise ValueError(f"{path}: cannot locate the development version")
        sections[index] = new
        file.write_text("".join(sections))
    check_metadata(
        lambda path: (stage / path).read_text(),
        version,
        ["crates-io"],
    )


def check_stage(stage: Path) -> None:
    """Reject any staged change other than the two metadata files."""

    changed = set(
        git(
            "diff",
            "--name-only",
            "--no-renames",
            "HEAD",
            "--",
            root=stage,
        ).splitlines()
    )
    if (
        changed != set(METADATA)
        or git("diff", "--cached", "--name-only", root=stage)
        or git("ls-files", "--others", "--exclude-standard", root=stage)
    ):
        raise ValueError("unexpected changes in release worktree")


def stage_release(stage: Path, target: Path, version: str) -> None:
    """Create and patch a detached release worktree with external artifacts."""

    if (
        stage.exists()
        or stage.is_relative_to(ROOT)
        or target.is_relative_to(ROOT)
        or target.is_relative_to(stage)
    ):
        raise ValueError(
            "use a fresh stage and an external target directory outside both "
            "checkouts"
        )
    git("worktree", "add", "--detach", str(stage), "HEAD")
    patch_metadata(stage, version)
    check_stage(stage)


def _archive_read(package: tarfile.TarFile, prefix: PurePosixPath, path: str) -> bytes:
    member = package.getmember(str(prefix / path))
    if not member.isfile():
        raise ValueError(f"archive member is not a file: {path}")
    extracted = package.extractfile(member)
    if extracted is None:
        raise ValueError(f"archive member could not be read: {path}")
    with extracted:
        return extracted.read()


def verify_archive(archive: Path, stage: Path, version: str) -> str:
    """Validate archive identity/provenance and return its SHA-256 digest."""

    if archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ValueError("crate archive exceeds the 10 MB release size limit")
    prefix = PurePosixPath(f"{NAME}-{version}")
    with tarfile.open(archive, "r:gz") as package:
        unpacked_bytes = 0
        for member in package.getmembers():
            path = PurePosixPath(member.name)
            try:
                relative = path.relative_to(prefix)
            except ValueError as error:
                raise ValueError(
                    f"archive member is outside {prefix.as_posix()}: {member.name}"
                ) from error
            if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
                raise ValueError(f"archive member has an unsafe path: {member.name}")
            if not member.isfile():
                raise ValueError(f"archive member is not a regular file: {member.name}")
            unpacked_bytes += member.size
            if member.size < 0 or unpacked_bytes > MAX_UNPACKED_BYTES:
                raise ValueError("crate archive exceeds the expanded size limit")

        manifest = tomllib.loads(_archive_read(package, prefix, "Cargo.toml").decode())[
            "package"
        ]
        if (
            manifest.get("name") != NAME
            or manifest.get("version") != version
            or manifest.get("publish") != ["crates-io"]
        ):
            raise ValueError("archive manifest does not identify the staged release")
        if own_package(_archive_read(package, prefix, "Cargo.lock").decode()).get(
            "version"
        ) != version:
            raise ValueError("archive lockfile does not identify the staged release")

        member_names = {PurePosixPath(member.name) for member in package.getmembers()}
        vcs_path = prefix / ".cargo_vcs_info.json"
        if vcs_path in member_names:
            vcs = json.loads(_archive_read(package, prefix, ".cargo_vcs_info.json"))
            if (
                not isinstance(vcs, dict)
                or vcs.get("git")
                != {"sha1": git("rev-parse", "HEAD", root=stage), "dirty": True}
                or vcs.get("path_in_vcs") != ""
            ):
                raise ValueError(
                    "archive provenance does not identify the staged checkout"
                )

        original_manifest = _archive_read(package, prefix, "Cargo.toml.orig")
        if original_manifest != (stage / "Cargo.toml").read_bytes():
            raise ValueError("archive original manifest does not match the staged release")
        for member in package.getmembers():
            relative = PurePosixPath(member.name).relative_to(prefix)
            path = relative.as_posix()
            if path in {
                "Cargo.toml",
                "Cargo.lock",
                "Cargo.toml.orig",
                ".cargo_vcs_info.json",
            }:
                continue
            source = stage.joinpath(*relative.parts)
            if not source.is_file() or _archive_read(package, prefix, path) != source.read_bytes():
                raise ValueError(f"archive contains unexpected {path} bytes")

    with archive.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    dev = commands.add_parser("check-dev")
    dev.add_argument("revision")
    dev.add_argument("--base")
    stage_parser = commands.add_parser("stage")
    stage_parser.add_argument("version")
    stage_parser.add_argument("revision")
    stage_parser.add_argument("--body-output", type=Path, required=True)
    stage_parser.add_argument("--digest-output", type=Path, required=True)
    stage_parser.add_argument("--target-dir", type=Path, required=True)
    stage_parser.add_argument("--stage-dir", type=Path, required=True)
    stage_parser.add_argument(
        "--local",
        action="store_true",
        help="validate the canonical local origin",
    )
    args = parser.parse_args()
    try:
        if args.command == "check-dev":
            check_dev(args.revision, args.base)
            return 0

        body, _ = validate(args.version, args.revision, local=args.local)
        stage, target = args.stage_dir.resolve(), args.target_dir.resolve()
        stage_release(stage, target, args.version)
        subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "--all-features",
                "--target-dir",
                str(target),
            ],
            cwd=stage,
            check=True,
        )
        subprocess.run(
            [
                "python3",
                "-B",
                "tools/reference_check.py",
                "check-package",
            ],
            cwd=stage,
            check=True,
        )
        subprocess.run(
            [
                "cargo",
                "package",
                "--allow-dirty",
                "--locked",
                "--registry",
                "crates-io",
                "--all-features",
                "--target-dir",
                str(target),
            ],
            cwd=stage,
            check=True,
        )
        archive = target / "package" / f"{NAME}-{args.version}.crate"
        check_stage(stage)
        digest = verify_archive(archive, stage, args.version)
        args.body_output.write_text(body)
        args.digest_output.write_text(digest + "\n")
        print(digest)
    except (
        json.JSONDecodeError,
        KeyError,
        OSError,
        subprocess.CalledProcessError,
        tarfile.TarError,
        tomllib.TOMLDecodeError,
        ValueError,
    ) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
