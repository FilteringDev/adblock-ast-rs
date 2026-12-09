# Contributing to adblock-ast-rs

Thanks for helping develop the Rust implementation of AGTree. Treat the
TypeScript AGTree package as the behavior reference, but implement behavior in
idiomatic Rust with explicit tests rather than translating syntax line by line.

Use repository-relative paths in documentation, issues, commands, and pull
request notes. Run development commands from the repository root.

## Repository layout

| Path | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Package metadata, locked dependencies, lint policy, and toolchain. |
| `src/lib.rs` | Public crate modules and crate-level documentation. |
| `src/nodes.rs` | Shared AST model. |
| `src/parser/` | Rule, filter-list, comment, cosmetic, and network parsers. |
| `src/generator/` | AST-to-filter-list serialization. |
| `src/converter/` | Syntax conversion implemented over stable AST values. |
| `src/pipeline.rs` | Default-enabled, optional-feature-gated bounded Tokio streaming. |
| `src/validator.rs`, `src/compatibility_tables/` | Compatibility-aware validation and support data. |
| `src/tokenizer.rs`, `src/utils.rs`, internal `src/ast_utils.rs` | Shared lexical, general, and AST-specific helpers. |
| `src/errors.rs`, `src/version.rs` | Public error and version types. |
| `tests/` | Integration tests through the public API. |
| `docs/` | Architecture and porting contracts. |
| `.github/workflows/` | CI definitions. |

## Contribution workflow

1. Identify the responsibility that owns the behavior before changing files.
2. Make the smallest complete change that preserves documented behavior.
3. Add or update focused regression tests whenever behavior changes. Test
   public entry points and affected implementation paths.
4. Add Rust documentation for public APIs, update `README.md` for user-visible
   usage, and update `docs/` when a contract or architecture boundary changes.
5. Run the complete relevant checks below. Record checks that could not run and
   do not hide unrelated failures.
6. Keep generated output, local editor configuration, and temporary fixtures
   out of commits.

The repository implements the owned AST, synchronous parser/generator,
compatibility tables, validator, converter, and bounded Tokio pipeline. It is
not a claim of full TypeScript AGTree parity: unsupported constructs must be
reported with typed errors, and documentation must distinguish proven behavior
from intentional non-goals. Do not expose placeholder APIs.

## Toolchain and checks

Use the toolchain pinned in `rust-toolchain.toml`:

```sh
cargo fmt --all --check
cargo build --all-targets --all-features --locked
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked
```

The two Clippy commands are intentional. The first covers every feature and the
second covers the default feature set. Also run the complete no-default
boundary:

```sh
cargo build --all-targets --no-default-features --locked
cargo test --no-default-features --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --no-default-features --no-deps --locked
```

Run `cargo fmt --all` only to apply formatting, then rerun the check.

The current MSRV and pinned toolchain are both `1.100.1`. Change
`rust-toolchain.toml`, `Cargo.toml`, and the documented compatibility policy
together when the MSRV moves. CI installs the checked-in toolchain from
`rust-toolchain.toml` and uses `--locked`.

## Module and API organization

Keep each module focused on one responsibility. Public functionality belongs
in the crate root only when it is a stable entry point; otherwise expose it
through the owning module. Preserve the flow `parser -> AST -> generator`.
Parser and generator behavior should be verified with round-trip tests, while
conversion and validation should consume the same AST rather than reparsing
text independently.

The root is a curated allow-list for the AGTree v5-style entry-point vocabulary:
pipeline parser/generator/converter/validator types, implemented AST nodes and
discriminants, platform registry types, walker types, and public errors. Do not
replace it with wildcard re-exports or expose internal parser buffer layouts.
Structural composition belongs under `parser`; bounded Tokio I/O remains under
the feature-gated `pipeline` module.

Add a public API only with rustdoc, an error contract, and focused tests.
Use source spans that describe byte ranges consistently. Prefer typed errors
over stringly typed failures. Do not use `unsafe` unless a reviewed contract
requires it; the crate currently denies unsafe code.

Platform compatibility is injected explicitly. Do not add process-global
mutable platform registration. User-defined platform/group support must retain
independently tagged network modifier, cosmetic modifier, scriptlet, redirect,
selector, JSONPath, and trust capabilities; unknown support must fail closed.

Compatibility data is a separate responsibility. Keep product and syntax
knowledge in `compatibility_tables` instead of embedding special cases in
parsers. Update generated compatibility documents from authoritative data
when that data is introduced.

## Tests and temporary data

Keep unit tests next to implementation details and integration tests under
`tests/`. A test should exercise the user-visible entry point and the relevant
edge cases rather than restating implementation constants.

For parsers, cover valid input, malformed input, all supported line endings,
location boundaries, tolerant versus strict behavior, and parse/generate
round trips. For converters and validators, cover unchanged output, successful
conversion, unsupported syntax, invalid input, and platform-specific behavior.

Use unique temporary directories for generated fixtures and clean them up even
when a test fails. Do not commit files from `target/`.

## Dependency additions

Record why a dependency is needed, alternatives considered, affected features,
license, maintenance status, target/MSRV compatibility, and unsafe-code impact.
Prefer a focused dependency only after the behavior is specified. Keep optional
capabilities behind Cargo features and test each feature independently.

Review the complete `Cargo.lock` delta. Do not use an unpinned Git dependency.

## External behavior references

AGTree, AdGuard documentation/scriptlets, and uBlock are behavior references,
not vendored dependencies. Do not add reference checkouts, git submodules,
downloaded patches, or third-party implementation copies to this repository.
The crate's normal build and tests must work with every reference environment
variable unset and must not perform reference downloads.

Use `tools/reference-sources.toml` for public repository URLs, exact 40-character
commits, selected blob hashes, licenses, admitted use, and authority. GPL and
undeclared sources are admitted for behavior reference only. For optional local
conformance work, clone the public references outside this repository and set:

- `ADBLOCK_AST_AGTREE_ROOT`
- `ADBLOCK_AST_KNOWLEDGE_BASE_ROOT`
- `ADBLOCK_AST_SCRIPTLETS_ROOT`
- `ADBLOCK_AST_UBO_ROOT`
- `ADBLOCK_AST_UBO_WIKI_ROOT`

Then run:

```sh
python3 tools/reference_check.py verify
tools/run-with-references.sh <build-or-debug-command>
```

The verifier rejects roots inside the project, dirty or shallow authoritative
checkouts, unpinned commits, mismatched selected blobs, copied selected blobs,
nested Git metadata, and forbidden reference paths. CI uses the separate
`reference-conformance.yml` workflow, where pinned `actions/checkout` steps
populate staging directories before they are moved to the runner's temporary
directory. The workflow never uploads or packages those checkouts.

Run `python3 tools/reference_check.py check-repository` and
`python3 tools/reference_check.py check-workflow`; run
`python3 tools/reference_check.py check-package` before committing changes that
touch external-reference or compatibility-data tooling. The scheduled
reference workflow also reports pin drift through
`python3 tools/reference_check.py pin-freshness` without silently changing any
pin. GPL-3.0 reference implementations may inform independently written
behavior tests, but their code or generated catalogs must not be copied into the
Apache-2.0 crate.

## Continuous integration

`check.yml` is the required pull-request gate:

- verify whitespace, formatting, Clippy, and rustdoc;
- reject vendored reference repositories and package-content leakage;
- build and test all targets and features on Linux x86_64;
- build and test without optional features on Linux x86_64, with no-default
  Clippy and rustdoc covered by the lint job;
- repeat the native build and test matrix on Linux AArch64; and
- require `Cargo.lock` through locked commands.

`toolchains.yml` checks the manifest-declared MSRV and current stable, beta, and
nightly releases. Stable remains blocking. A beta failure on a pull request and
nightly failures are reported without blocking unrelated changes. Moving
toolchains also run weekly.

All third-party workflow actions must be pinned to full commit SHAs. Workflows
use read-only permissions and do not persist checkout credentials.

## Commit messages

Use Conventional Commits in the form `<type>(<scope>): <subject>`. Use `feat`,
`fix`, `chore`, `docs`, `ci`, `refactor`, `test`, or `perf` for the type, an
affected responsibility for the scope, and a short imperative subject.

```text
feat(parser): parse basic network rules
docs(contributing): document round-trip test requirements
```

Keep commit descriptions reproducible with repository-relative paths and exact
commands. Include assistance trailers when an agent or model assisted the work,
using the identity reported by the host.

## License

The project is Apache-2.0 licensed. Contributions are accepted under that
license, including implementations informed by the TypeScript behavior
reference. Do not import code or data whose license is incompatible with
Apache-2.0 without a documented compatibility review.
