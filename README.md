# adblock-ast-rs

`adblock-ast-rs` will provide a Rust toolkit for parsing, generating,
converting, and validating adblock filter rules through a shared abstract
syntax tree. The Rust API is intended to cover the responsibilities of the
TypeScript AGTree package in
[`tsurlfilter/packages/agtree`](https://github.com/AdguardTeam/tsurlfilter/tree/master/packages/agtree).

## Status

This repository has an implemented shared AST, typed diagnostics, tokenizer,
line scanner, and scriptlet parser/generator slice. The current parser and
generator support AdGuard, uBlock Origin, and Adblock Plus scriptlet rules plus
empty and tolerant-invalid filter-list entries. Comments, network rules, other
cosmetic bodies, conversion, compatibility validation, and async pipelines are
still planned. The project is not published to crates.io.

The crate makes no operating-system assumptions in its source. Initial CI
covers Linux x86_64 and AArch64; support for other operating systems and Rust
targets may be added after behavior exists to test.

## Implemented AST contract

`adblock_ast::nodes` provides owned, thread-safe rule, filter-list, domain,
modifier, and scriptlet values. Scriptlet arguments retain decoded text,
optional raw spelling, quote style, and byte spans; absent parameters remain
distinct from quoted empty strings. `adblock_ast::parser::ParserOptions`
defines strict/tolerant, raw, location, and syntax controls, while
`adblock_ast::errors` provides span-aware parse, generation, conversion, and
validation diagnostics.

## Implemented lexical contracts

`adblock_ast::tokenizer` provides borrowed UTF-8 token and filter-list line
iterators with half-open byte spans. Cosmetic separators retain their AGTree
raw-content behavior, while line scanning recognizes CRLF, LF, and CR.
`adblock_ast::utils` provides parity-aware escape, quote/regex-aware search and
split, quote, and rule-whitespace helpers. These primitives do not constitute
parser or generator behavior.

## Scriptlet parsing and generation

```rust
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

let rule = parse_rule(
    "example.org#%#//scriptlet('set-constant', 'ads', 'false')",
    &ParserOptions::default(),
)?;
let text = generate_rule(&rule)?;
assert_eq!(text, "example.org#%#//scriptlet('set-constant', 'ads', 'false')");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Both rule-level and filter-list entry points preserve strict/tolerant errors,
half-open UTF-8 byte spans, optional raw text, and CRLF/LF/CR boundaries.

## Requirements

- Rust 1.100.1, pinned in `rust-toolchain.toml`
- `rustfmt` and Clippy, installed as toolchain components

`Cargo.toml` declares the same minimum supported Rust version as the pinned
development toolchain. Use `rustup` from the repository root so Cargo selects
the checked-in toolchain.

## Verification

```sh
cargo fmt --all --check
cargo build --all-targets --all-features --locked
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked
```

## Repository layout

| Path | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Package metadata, reproducible dependencies, and Rust toolchain policy. |
| `src/nodes.rs` | Owned shared AST contracts. |
| `src/errors.rs` | Typed source-span and operation diagnostic contracts. |
| `src/parser/` | Scriptlet rule and filter-list parsing plus parser options. |
| `src/generator/` | Scriptlet, invalid/empty rule, and filter-list generation. |
| `src/converter/` | Planned syntax conversion APIs. |
| `src/validator.rs` | Planned compatibility-aware validation. |
| `src/compatibility_tables/` | Planned data-backed syntax and product support queries. |
| `src/tokenizer.rs`, `src/utils.rs` | Implemented borrowed tokenization, line scanning, and shared lexical helpers. |
| `src/ast_utils.rs` | Planned AST-specific utilities. |
| `tests/` | Public API and behavior regression tests. |
| `docs/architecture.md` | The TypeScript-to-Rust responsibility map and implementation order. |
| `.github/workflows/` | Required repository and moving-toolchain checks. |

## Development and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before making changes and
[AGENTS.md](AGENTS.md) for the agent-oriented repository guide. Security
reports must follow [SECURITY.md](SECURITY.md).

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
