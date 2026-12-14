#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$repo_root"

python3 tools/reference_check.py verify-oracle-sources \
    --manifest tools/extended-css-oracle-sources.toml

if (( $# == 0 )); then
    echo "Pinned extended-CSS oracle roots verified."
    exit 0
fi

exec "$@"
