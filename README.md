# adblock-ast-rs

`adblock-ast-rs` will provide a Rust toolkit for parsing, generating,
converting, and validating adblock filter rules through a shared abstract
syntax tree. The Rust API is intended to cover the responsibilities of the
TypeScript AGTree package in
[`tsurlfilter/packages/agtree`](https://github.com/AdguardTeam/tsurlfilter/tree/master/packages/agtree).

## Status

This repository has an implemented shared AST, typed diagnostics, tokenizer,
line scanner, comment parser/generator slice, scriptlet parser/generator slice,
and the cosmetic-rule slice. The parser and generator support simple, metadata,
preprocessor, AGLint configuration, hint, and agent comments, scriptlets,
element selectors, AdGuard/uBlock/Adblock Plus CSS bodies, raw JavaScript
bodies, raw/default or structured opt-in HTML selectors, basic network rules,
and hosts-file rules plus empty/tolerant-invalid entries. Static modifier,
redirect, and scriptlet compatibility tables are generated from the pinned
MIT-licensed AGTree data, and the validator performs platform, lifecycle,
modifier, scriptlet-contract, trust, and conservative JSONPath checks without
mutating the AST. Synchronous conversion now transforms owned AST values for a
concrete AdGuard, uBlock Origin, or Adblock Plus target. The default
`tokio-pipeline` feature adds bounded asynchronous filter-list streaming.
General structured selector conversion is still intentionally limited. The
project is not published to crates.io.

The crate makes no operating-system assumptions in its source. Initial CI
covers Linux x86_64 and AArch64; support for other operating systems and Rust
targets may be added after behavior exists to test.

## Implemented AST contract

`adblock_ast::nodes` provides owned, thread-safe rule, comment, network, host,
filter-list, domain, modifier, selector, and scriptlet values. Comment values
retain metadata, source locations, and lexical state without a JSON dependency.
Scriptlet, comment, and selector values retain decoded semantic text, optional
raw spelling, and byte spans as applicable; absent scriptlet parameters remain
distinct from quoted empty strings.
`adblock_ast::parser::ParserOptions` defines strict/tolerant, raw, location,
comment omission, and syntax controls, while `adblock_ast::errors` provides
span-aware parse, generation, conversion, and validation diagnostics.

## Compatibility metadata

`adblock_ast::compatibility_tables` exposes generated, exact-name modifier,
redirect, and scriptlet queries for concrete or grouped platform masks.
Lookups distinguish logical-row aliases from platform-variant existence and
include copied source paths, commits, blob hashes, licenses, and independently
authored scriptlet argument/trust provenance. Normal runtime use does not read
reference files or the network.

## Validation

```rust
use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::parser::{ParserOptions, parse_rule};
use adblock_ast::validator::{ValidationOptions, validate_rule};

let rule = parse_rule(
    "||example.org^$domain=example.org",
    &ParserOptions::default(),
)?;
let result = validate_rule(
    &rule,
    &ValidationOptions::new(SpecificPlatform::AdgExtChrome),
);
assert!(result.is_valid());
# Ok::<(), Box<dyn std::error::Error>>(())
```

Validation is read-only: it consumes the existing AST and never reparses raw
text. Errors are fatal; typed warnings such as deprecation or recognized but
not-yet-analyzed JSONPath constructs do not change `is_valid()`. Diagnostics
retain the narrowest available source span, or `None` when locations were not
collected. Safe options disable trusted-list, trusted-resource, and JSONPath
assignment permission independently. Scriptlet scope comes from the AST
exception marker and domains; it is not inferred from raw rule text.

## Conversion

```rust
use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

let rule = parse_rule(
    "example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')",
    &ParserOptions::default(),
)?;
let converted = convert_rule(
    &rule,
    &ConversionOptions::new(SpecificPlatform::UboExtChrome),
)?;
assert_eq!(
    generate_rule(&converted.rules[0])?,
    "example.org##+js(set-constant.js, ads, [])"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`convert_rule` and `convert_filter_list` are transactional, deterministic,
read-only AST operations with no parser round trip or runtime I/O. Compatible
one-to-many results (notably Adblock Plus multi-call snippets) expand in
source order. Unchanged values are exact owned clones; changed rule-level raw
text and source spans are cleared while retained line endings remain intact.
Compatibility tables drive modifier, redirect, and scriptlet target names.

## Bounded async pipeline

With the default `tokio-pipeline` feature, `pipeline::process_filter_list`
accepts any `tokio::io::AsyncBufRead` and `tokio::io::AsyncWrite`. It preserves
CRLF, LF, and CR lexemes, processes chunks on Tokio's blocking pool, and writes
results in source order.

```rust
use adblock_ast::pipeline::{PipelineOptions, process_filter_list};

async fn stream_filter_list() -> Result<(), Box<dyn std::error::Error>> {
    let input = b"! header\r\n||example.org^\n";
    let mut reader = tokio::io::BufReader::new(&input[..]);
    let mut writer = Vec::new();
    let report =
        process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None).await?;
    assert_eq!(writer, input);
    assert_eq!(report.input_bytes, input.len());
    Ok(())
}
```

The limits are validated before I/O. A chunk reservation is six times the
larger chunk/line bound plus the retained diagnostic-byte budget; output is
appended incrementally and rejected if it exceeds twice the source bound. The
aggregate budget covers the configured workers plus one coordinator
reservation, while chunk line count and structural token count are preflighted
to keep parsed AST allocation bounded. Tolerant diagnostics are retained only
within explicit count/byte limits and the report records omissions. Explicit
cancellation stops new reads and scheduling, then joins
already-started blocking work before returning; it may follow partial I/O and
is not instant cancellation. Dropping the future cannot perform that join, and
started blocking work may finish, but no writer task is detached.

`--no-default-features` excludes Tokio and the `pipeline` module while retaining
the synchronous parser, generator, converter, and validator APIs. Tokio
runtime construction is the caller's responsibility.

The implemented subset includes basic network aliases, supported redirect
resources, element/CSS rules, ordinary structured HTML selectors, scriptlet
prefix/alias normalization, the domain-modifier bridge, and the documented
set-constant, prevent-fetch, remove selector, and prune-response transforms.
Hosts rules, raw JavaScript cross-syntax conversion, arbitrary special
selector rewriting, unsupported platform modifiers/resources, ABP raw JSONPath
crossing, mutation JSONPath, and untrusted `v2:`/AdGuard JSONPath mode crossing
return typed errors rather than lossy output.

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

## Cosmetic parsing and generation

```rust
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

let rule = parse_rule(
    "example.org#$#@media screen {.ad { color: red }}",
    &ParserOptions::default(),
)?;
assert_eq!(
    generate_rule(&rule)?,
    "example.org#$#@media screen { .ad { color: red } }"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`parse_cosmetic_rule` and `parse_rule` recognize all implemented cosmetic
separators, including common and extended element hiding, AdGuard/uBlock
Origin/Adblock Plus CSS, scriptlets, raw JavaScript, and raw HTML filtering.
Comments are recognized first and cosmetic syntax is recognized before network
rules. The direct parser always reports typed strict errors; tolerant rule and
filter-list parsing retain invalid input.

Element selectors and JavaScript bodies remain semantic `Value<String>` text.
HTML filtering also retains its selector text by default, but setting
`ParserOptions::parse_html_filtering_bodies` creates a source-aware
`SelectorList` containing compounds, combinators, attributes, and pseudo-class
arguments. The structured tree is authoritative for generation when present;
otherwise the retained raw/default selector is used. AdGuard CSS keeps media,
selector, declarations, and removal state separately for compact generation,
while uBlock action pseudos are normalized without parsing a full selector AST.

## Comment parsing and generation

```rust
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

let rule = parse_rule(
    "[AdGuard 4.0; uBlock Origin 1.55]",
    &ParserOptions::default(),
)?;
assert_eq!(
    generate_rule(&rule)?,
    "[AdGuard 4.0; uBlock Origin 1.55]"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Comments are recognized before scriptlet syntax. The direct
`parse_comment_rule` entry point is always strict; `parse_rule` can retain
malformed comments as invalid rules in tolerant mode. Supported comment
generation is canonical and does not reuse stale raw parameter spelling.
AGLint configuration values are represented semantically for a dependency-free
JSON5-compatible subset (objects, arrays, strings, booleans, null, numbers, and
trailing commas). Generation emits compact JSON syntax without wrapper braces.
JSON5 comments and uncommon escape forms are currently reported as typed syntax
errors rather than interpreted.

## Network and hosts parsing and generation

```rust
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

let rule = parse_rule(
    "@@||example.org^$important,domain=example.org",
    &ParserOptions::default(),
)?;
assert_eq!(
    generate_rule(&rule)?,
    "@@||example.org^$important,domain=example.org"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`parse_network_rule` and `parse_host_rule` are strict direct entry points.
Rule-level parsing recognizes comments and scriptlets first, then basic network
rules; setting `ParserOptions::parse_host_rules` additionally recognizes hosts
syntax before falling back to a basic network rule. Network generation emits
canonical comma-separated modifiers. Domain-only hosts rules carry an implicit
`0.0.0.0` address and therefore generate in full hosts-file form.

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

Also run the no-default build, tests, and docs:

```sh
cargo build --all-targets --no-default-features --locked
cargo test --no-default-features --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --no-default-features --no-deps --locked
```

## Repository layout

| Path | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Package metadata, reproducible dependencies, and Rust toolchain policy. |
| `src/nodes.rs` | Owned shared AST contracts. |
| `src/errors.rs` | Typed source-span and operation diagnostic contracts. |
| `src/parser/` | Comment, cosmetic, scriptlet, network, hosts, and filter-list parsing plus parser options. |
| `src/generator/` | Comment, cosmetic, scriptlet, network, hosts, invalid/empty rule, and filter-list generation. |
| `src/converter/` | Implemented read-only rule/filter-list AST conversion for concrete targets. |
| `src/pipeline.rs` | Implemented bounded Tokio async stream processing behind `tokio-pipeline`. |
| `src/validator.rs` | Implemented read-only compatibility and conservative JSONPath validation. |
| `src/compatibility_tables/` | Implemented generated data-backed syntax and product support queries. |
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
