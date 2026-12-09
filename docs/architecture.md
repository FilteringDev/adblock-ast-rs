# Architecture

## Goal

The crate is intended to reproduce the user-visible responsibilities of the
TypeScript AGTree package with idiomatic, testable Rust. The TypeScript package
defines the behavior reference, but it does not prescribe Rust object shapes,
ownership, allocation, or error implementation.

## Responsibility map

| AGTree responsibility | Rust ownership | Initial scope |
| --- | --- | --- |
| AST node definitions | `nodes` | Public module scaffold |
| AST mutation and helpers | `ast_utils` | Public module scaffold |
| Rules, comments, cosmetic rules, network rules, and filter-list parsing | `parser` | Public module scaffold |
| Rule and filter-list generation | `generator` | Public module scaffold |
| Raw and AST conversion | `converter` | Public module scaffold |
| Compatibility validation | `validator` | Public module scaffold |
| Modifier, redirect, and scriptlet support data | `compatibility_tables` | Public module scaffold |
| Token streams and balancing | `tokenizer` | Public module scaffold |
| Categorization and shared primitives | `utils` | Public module scaffold |
| Syntax, conversion, and validation errors | `errors` | Public module scaffold |
| Package version | `version` | Implemented as a crate constant |

## Core dependency direction

The intended dependency direction is:

```text
tokenizer -> parser -> nodes
                 |
                 v
          AST utilities -> generator
                 |
                 +-> converter
                 +-> validator <- compatibility_tables
```

`parser` constructs typed AST values. `generator` serializes the same values.
Converters should transform AST values instead of embedding another parser.
Validators consume AST values plus compatibility data. Lower-level utility
modules must not depend on a higher-level parser or converter.

## Contracts to define before implementation

1. **AST and location model.** Define borrowed versus owned text, enum shapes,
   raw-preservation policy, and half-open byte spans. Cover empty, invalid,
   comment, cosmetic, network, and filter-list nodes.
2. **Strict and tolerant parsing.** Define when malformed input returns a typed
   invalid node and when it is rejected as an error. Define callback or result
   behavior without requiring heap allocation on every parse.
3. **Round trips.** Preserve source where fidelity requires it; otherwise
   generate the canonical representation. Test CRLF, LF, and CR boundaries.
4. **Errors.** Keep syntax, conversion, and validation failures typed and
   associated with the narrowest useful source span.
5. **Compatibility data.** Model platform, product, resource, modifier,
   redirect, and scriptlet support separately from parsing.

## Implementation order

1. Introduce the minimal AST, source spans, raw text policy, and syntax enums.
2. Implement empty rules, comments, and a filter-list line scanner.
3. Add parse/generate tests for basic network and host rules.
4. Add cosmetic rule and selector coverage after shared tokenization is stable.
5. Add compatibility tables and validator queries.
6. Add conversion APIs over the tested AST and generator.
7. Add property, corpus, differential, fuzz, benchmark, and downstream
   integration tests when their corresponding behavior exists.

Each phase must add public documentation and focused tests. A new dependency
requires the admission record described in `CONTRIBUTING.md`.

## Current non-goals

The scaffold intentionally does not contain AST definitions, parser behavior,
copied compatibility YAML, conversion rules, or placeholder production APIs.
It does not promise wire compatibility with TypeScript object serialization.
Those decisions belong to a future behavior specification and must be reviewed
with tests.
