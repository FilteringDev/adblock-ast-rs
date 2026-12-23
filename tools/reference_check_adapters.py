"""Check hard-coded oracle adapter facts against admitted manifests."""

from __future__ import annotations

import re
from pathlib import Path

if __package__:
    from .reference_check_common import OracleAdapterCheckError
    from .reference_check_manifest import load_oracle_manifest
else:
    from reference_check_common import OracleAdapterCheckError
    from reference_check_manifest import load_oracle_manifest


COMMIT_CONSTANT_PATTERN = re.compile(
    r"\b[A-Z][A-Z0-9_]*COMMIT\s*=\s*[\"']([0-9a-f]{40})[\"']"
)
REQUIRE_HEAD_PATTERN = re.compile(
    r"\brequireHead\([\s\S]{0,200}?[\"']([0-9a-f]{40})[\"']"
)
BLOB_CONSTANT_PATTERN = re.compile(
    r"\b[A-Z][A-Z0-9_]*BLOB\s*=\s*[\"']([0-9a-f]{40})[\"']"
)
RUNTIME_CONSTANT_PATTERN = re.compile(
    r"\bEXPECTED_(RUST|NODE|GO|SWIFT)\s*=\s*[\"']([^\"']+)[\"']"
)
RUNTIME_PREFIX = {"node": "v", "go": "go"}
REGEX_ADAPTER_FILES = {
    "ubo": "ubo.mjs",
    "ubol": "ubol.mjs",
    "tsurlfilter": "tsurlfilter.mjs",
    "urlfilter": "urlfilter.py",
    "safari-converter": "safari_converter.py",
    "abp-extensions": "abp_extensions.mjs",
    "abp2dnr": "abp2dnr.mjs",
    "brave": "brave.py",
    "firefox": "firefox.py",
    "wblock": "wblock.py",
}
EXTENDED_CSS_ADAPTER_FILES = {
    "adguard-extended-css": "adguard.mjs",
    "ubo-extended-css": "ubo.mjs",
    "ubol-extended-css": "ubol.mjs",
    "abp-extended-css": "abp.mjs",
    "brave-extended-css": "brave.py",
    "wblock-extended-css": "wblock.py",
    "safari-extended-css": "safari.py",
}
RELATED_ADAPTER_COMMITS = {
    "abp-extensions": {"abp2dnr"},
}


def _read_adapter(path: Path) -> str:
    try:
        contents = path.read_bytes()
    except OSError as error:
        raise OracleAdapterCheckError(
            f"oracle adapter could not be read: {path.name}"
        ) from error
    if len(contents) > 1_000_000:
        raise OracleAdapterCheckError(
            f"oracle adapter exceeds the size limit: {path.name}"
        )
    try:
        return contents.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OracleAdapterCheckError(
            f"oracle adapter is not UTF-8: {path.name}"
        ) from error


def _normalize_runtime(runtime: str, value: str) -> str:
    prefix = RUNTIME_PREFIX.get(runtime)
    if prefix is not None and value.startswith(prefix):
        return value[len(prefix) :]
    return value


def _source_file_map(manifest_path: Path) -> dict[str, str]:
    if manifest_path.name == "regex-oracle-sources.toml":
        return REGEX_ADAPTER_FILES
    if manifest_path.name == "extended-css-oracle-sources.toml":
        return EXTENDED_CSS_ADAPTER_FILES
    raise OracleAdapterCheckError(
        f"unsupported oracle adapter manifest: {manifest_path.name}"
    )


def check_oracle_adapters(manifest_path: Path, adapters_directory: Path) -> None:
    """Reject adapter pin constants absent from the admitted manifest."""

    try:
        sources = load_oracle_manifest(manifest_path)
    except (OSError, ValueError) as error:
        raise OracleAdapterCheckError(
            "oracle adapter manifest could not be read"
        ) from error
    if not adapters_directory.is_dir():
        raise OracleAdapterCheckError("oracle adapter directory is unavailable")

    file_map = _source_file_map(manifest_path)
    adapter_sources: dict[str, list[object]] = {}
    for source in sources:
        adapter_sources.setdefault(source.adapter, []).append(source)
    if set(adapter_sources) != set(file_map):
        raise OracleAdapterCheckError(
            "oracle adapter manifest does not match the checked adapter surface"
        )

    for adapter, members in adapter_sources.items():
        adapter_path = adapters_directory / file_map[adapter]
        if not adapter_path.is_file():
            raise OracleAdapterCheckError(
                f"oracle adapter file is missing: {adapter_path.name}"
            )
        text = _read_adapter(adapter_path)
        commits = {
            *COMMIT_CONSTANT_PATTERN.findall(text),
            *REQUIRE_HEAD_PATTERN.findall(text),
        }
        related = RELATED_ADAPTER_COMMITS.get(adapter, set())
        expected_commits = {source.commit for source in members}
        expected_commits.update(
            source.commit for source in sources if source.adapter in related
        )
        allowed_commits = expected_commits | {
            item.commit for source in members for item in source.submodules
        }
        if not expected_commits <= commits or not commits <= allowed_commits:
            raise OracleAdapterCheckError(
                f"adapter commits do not match manifest: {adapter_path.name}"
            )

        expected_blobs = {
            blob.sha
            for source in members
            for blob in source.blobs
        }
        blob_constants = set(BLOB_CONSTANT_PATTERN.findall(text))
        unexpected_blob = next(
            (blob for blob in blob_constants if blob not in expected_blobs),
            None,
        )
        if unexpected_blob is not None:
            raise OracleAdapterCheckError(
                f"adapter blob is absent from manifest: "
                f"{adapter_path.name} {unexpected_blob}"
            )

        expected_runtimes = {
            runtime
            for source in members
            for runtime in [
                (
                    source.runtime,
                    source.runtime_version,
                ),
                *[
                    (item.name, item.version)
                    for item in source.additional_runtimes
                ],
            ]
            if runtime[0] is not None and runtime[1] is not None
        }
        observed_runtimes = {
            (runtime_name.lower(), _normalize_runtime(runtime_name.lower(), value))
            for runtime_name, value in RUNTIME_CONSTANT_PATTERN.findall(text)
        }
        if observed_runtimes != expected_runtimes:
            raise OracleAdapterCheckError(
                f"adapter runtimes do not match manifest: {adapter_path.name}"
            )
