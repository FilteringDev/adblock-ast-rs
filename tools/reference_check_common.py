"""Shared models and primitives for external reference checks."""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Sequence


DEFAULT_MANIFEST = Path("tools/reference-sources.toml")
DEFAULT_AGTREE_PUBLIC_SURFACE_MANIFEST = Path(
    "tools/agtree-public-surface-sources.toml"
)
DEFAULT_WORKFLOW = Path(".github/workflows/reference-conformance.yml")
DEFAULT_ORACLE_MANIFEST = Path("tools/regex-oracle-sources.toml")
DEFAULT_EXTENDED_CSS_ORACLE_MANIFEST = Path(
    "tools/extended-css-oracle-sources.toml"
)
DEFAULT_DIFF_UPDATE_MANIFEST = Path("tools/diff-update-sources.toml")
DEFAULT_ORACLE_WORKFLOW = Path(".github/workflows/regex-oracle-conformance.yml")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}\Z")
ISO_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
KEY_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ENVIRONMENT_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
REFERENCE_ENVIRONMENT_PATTERN = re.compile(r"ADBLOCK_AST_[A-Z0-9_]+_ROOT\Z")
REPOSITORY_PATTERN = re.compile(
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\Z"
)
ORACLE_BLOB_KINDS = frozenset({"license", "manifest", "code-entry"})
ORACLE_LICENSES = frozenset({"GPL-3.0", "GPL-3.0-or-later", "MPL-2.0"})
ORACLE_ADAPTER_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
ORACLE_SOURCE_FIELDS = frozenset(
    {
        "key",
        "provider",
        "repository",
        "checkout",
        "environment",
        "adapter",
        "group",
        "commit",
        "snapshot",
        "license",
        "admitted_use",
        "authority",
        "blobs",
        "submodules",
    }
)
ORACLE_SUBMODULE_FIELDS = frozenset(
    {"path", "provider", "repository", "checkout", "commit"}
)
ORACLE_BLOB_FIELDS = frozenset({"kind", "path", "sha"})
ORACLE_SOURCE_OPTIONAL_FIELDS = frozenset(
    {"group", "submodules", "runtime", "runtime_version", "additional_runtimes"}
)
ORACLE_RUNTIME_FIELDS = frozenset({"name", "version"})
RUNTIME_PATTERN = re.compile(r"[a-z0-9._-]+\Z")
RUNTIME_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")
NODE_VERSION_PATTERN = re.compile(r"\d+\.\d+\.\d+\Z")
KNOWN_REFERENCE_NAMES = frozenset(
    {
        "agtree",
        "tsurlfilter",
        "uBlock",
        "uBlock.wiki",
        "KnowledgeBase",
        "Scriptlets",
        "reference-stage",
        ".references",
    }
)
ALLOWED_LICENSE_USE_PAIRS = frozenset(
    {
        ("MIT", "behavior-only"),
        ("MIT", "behavior-and-compatibility-data"),
        ("GPL-3.0", "behavior-only"),
        ("MPL-2.0", "behavior-only"),
        ("UNDECLARED-REFERENCE-ONLY", "behavior-only"),
    }
)
FORBIDDEN_PACKAGE_PARTS = KNOWN_REFERENCE_NAMES | {
    "tools",
    ".github",
    ".gitmodules",
    "regex-oracle-sources.toml",
}
VIRTUAL_GENERATED_PACKAGE_FILES = frozenset({"Cargo.toml.orig"})


class ReferenceCheckError(Exception):
    """Base class for expected reference-check failures."""


class ManifestError(ReferenceCheckError):
    """The reference manifest is invalid."""


class ReferenceVerificationError(ReferenceCheckError):
    """A configured reference checkout could not be verified."""


class OracleVerificationError(ReferenceCheckError):
    """A configured regex oracle checkout could not be verified."""


class OracleAdapterCheckError(ReferenceCheckError):
    """A hard-coded oracle adapter fact is not admitted by its manifest."""


class RepositoryHygieneError(ReferenceCheckError):
    """The project repository contains forbidden reference content."""


class PackageContentError(ReferenceCheckError):
    """The Cargo package contains forbidden content."""


class WorkflowCheckError(ReferenceCheckError):
    """The reference workflow does not match the manifest."""


class PinFreshnessError(ReferenceCheckError):
    """Public reference HEADs could not be inspected."""


@dataclass(frozen=True)
class BlobSpec:
    """A tracked blob expected at a source commit."""

    path: str
    sha: str
    admitted_use: str


@dataclass(frozen=True)
class SourceSpec:
    """A validated manifest source."""

    key: str
    environment: str
    repository: str
    url: str
    commit: str
    snapshot: str
    license: str
    admitted_use: str
    authority: str
    history: bool
    blobs: tuple[BlobSpec, ...]


@dataclass(frozen=True)
class OracleBlobSpec:
    """A selected behavior-only blob from a regex oracle source."""

    kind: str
    path: str
    sha: str


@dataclass(frozen=True)
class OracleSubmoduleSpec:
    """A required Git submodule at an exact regex oracle revision."""

    path: str
    provider: str
    repository: str
    checkout: str
    commit: str

    @property
    def key(self) -> str:
        """Return the sanitized submodule path for diagnostic messages."""

        return self.path


@dataclass(frozen=True)
class OracleRuntimeSpec:
    """An exact optional runtime used by a regex oracle source."""

    name: str
    version: str


@dataclass(frozen=True)
class OracleSourceSpec:
    """A validated behavior-only regex oracle source."""

    key: str
    provider: str
    repository: str
    checkout: str
    environment: str
    adapter: str
    group: str | None
    commit: str
    snapshot: str
    license: str
    admitted_use: str
    authority: str
    blobs: tuple[OracleBlobSpec, ...]
    submodules: tuple[OracleSubmoduleSpec, ...]
    runtime: str | None
    runtime_version: str | None
    additional_runtimes: tuple[OracleRuntimeSpec, ...]


@dataclass(frozen=True)
class PinFreshnessResult:
    """The pinned and current public HEAD for one source."""

    key: str
    pinned: str
    current: str

def _display_relative_path(path: str) -> str:
    encoded: list[str] = []
    for character in path:
        codepoint = ord(character)
        if 32 <= codepoint < 127 and character != "\\":
            encoded.append(character)
        elif codepoint <= 0xFF:
            encoded.append(f"\\x{codepoint:02x}")
        elif codepoint <= 0xFFFF:
            encoded.append(f"\\u{codepoint:04x}")
        else:
            encoded.append(f"\\U{codepoint:08x}")
    return "".join(encoded)
def _safe_relative_parts(path: str) -> tuple[str, ...]:
    pure_path = PurePosixPath(path)
    if pure_path.is_absolute() or ".." in pure_path.parts or not pure_path.parts:
        raise ValueError("path is not repository-relative")
    return pure_path.parts
def git_blob_sha(contents: bytes) -> str:
    """Return the Git blob object ID for raw file or symlink contents."""

    header = f"blob {len(contents)}\0".encode("ascii")
    return hashlib.sha1(header + contents, usedforsecurity=False).hexdigest()
def _path_blob_sha(path: Path) -> str:
    if path.is_symlink():
        return git_blob_sha(os.fsencode(os.readlink(path)))
    return git_blob_sha(path.read_bytes())
def _manifest_blob_shas(
    sources: Iterable[SourceSpec | OracleSourceSpec],
) -> frozenset[str]:
    return frozenset(blob.sha for source in sources for blob in source.blobs)
def _run(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    error_type: type[ReferenceCheckError] = ReferenceVerificationError,
    failure: str = "command failed",
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=False,
        )
    except (OSError, ValueError) as error:
        raise error_type(failure) from error
