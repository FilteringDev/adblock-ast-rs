# AGENTS.md

## Project overview

`adblock-ast-rs` is the Rust implementation of the TypeScript AGTree toolkit for
adblock filter lists. It provides an owned shared AST, parser/generator
pipelines, conversion, compatibility-aware validation, AST traversal, and a
bounded Tokio stream processor. Public entry points follow an idiomatic AGTree
v5-style vocabulary, but the crate does not claim full TypeScript behavior
parity.

The crate is intended to be portable Rust without operating-system-specific
behavior. Initial CI covers Linux x86_64 and AArch64.

## Repository structure

- `Cargo.toml`, `Cargo.lock`, and `rust-toolchain.toml` define the crate and
  pin Rust 1.100.1.
- `src/nodes.rs` owns AST definitions.
- `src/parser/` owns token consumption and AST construction.
- `src/generator/` owns AST-to-text serialization.
- `src/converter/` owns syntax transformation.
- `src/validator.rs` and `src/compatibility_tables/` own compatibility-aware
  validation and data access.
- `src/tokenizer.rs`, `src/ast_utils.rs`, and `src/utils.rs` contain shared
  primitives with a narrower owner than the crate root.
- `src/errors.rs` owns public typed errors.
- `src/walker.rs` owns read-only AST traversal and search.
- `src/pipeline/` owns feature-gated bounded asynchronous stream processing.
- `tests/` contains integration tests against the public API.
- `docs/architecture.md` records the porting map and dependency order.
- `.github/workflows/` contains the required CI checks.

## Source of truth

`CONTRIBUTING.md` is the source of truth for workflow, checks, dependency
policy, tests, and commits. Read these sections before changing code:

- [Contribution workflow](CONTRIBUTING.md#contribution-workflow)
- [Toolchain and checks](CONTRIBUTING.md#toolchain-and-checks)
- [Module and API organization](CONTRIBUTING.md#module-and-api-organization)
- [Tests and temporary data](CONTRIBUTING.md#tests-and-temporary-data)
- [Dependency additions](CONTRIBUTING.md#dependency-additions)
- [Continuous integration](CONTRIBUTING.md#continuous-integration)

Keep the TypeScript
[`agtree`](https://github.com/AdguardTeam/tsurlfilter/tree/master/packages/agtree)
package as the behavior reference, but do not copy its implementation
mechanically. Rust ownership and API ergonomics take precedence when behavior
can be preserved.

## Implementation guidance

- Do not add placeholder public behavior or claim AGTree parity before focused
  implementation tests exist.
- Keep the core flow `parser -> AST -> generator` and add conversion on stable
  AST values.
- Keep syntax compatibility knowledge in `compatibility_tables`, not parser
  conditionals.
- Export stable entry points from the responsibility module and use crate-root
  re-exports sparingly.
- Document public APIs with input, output, error, source-location, and
  round-trip expectations.
- Add tests for strict and tolerant parsing, malformed input, CRLF/LF/CR
  boundaries, and parse/generate fidelity as those behaviors are introduced.
- Preserve the no-`unsafe` baseline unless a documented, reviewed reason
  requires changing the lint policy.

## Verification

Run the locked gate from `CONTRIBUTING.md` after changes:

```sh
python3 tools/check_line_count.py
cargo fmt --all --check
cargo build --all-targets --all-features --locked
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked
```

Report exact commands, results, and coverage limits. Do not report a skipped
check as passing.

## Change hygiene

Use repository-relative paths in public messages. Keep host paths, session
identifiers, tokens, private reports, and generated data out of commits.
Substantial work should be split into bounded responsibilities so that the
coordinating agent owns integration and final verification. Include assistance
trailers required by `CONTRIBUTING.md`.
