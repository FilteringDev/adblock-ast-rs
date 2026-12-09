//! Rust AST toolkit for adblock filter lists.
//!
//! The crate currently provides owned AST, typed diagnostics, lexical
//! primitives, strict/tolerant parser-to-generator behavior, generated
//! static modifier, redirect, and scriptlet compatibility data, and
//! read-only compatibility validation, plus deterministic owned-AST
//! conversion for concrete AdGuard, uBlock Origin, and Adblock Plus targets.
//! With the default `tokio-pipeline` feature, the `pipeline` module also
//! processes filter lists incrementally over bounded asynchronous input and
//! output.
//!
//! See [`CONTRIBUTING.md`](https://github.com/FilteringDev/adblock-ast-rs/blob/main/CONTRIBUTING.md)
//! for development requirements and `docs/architecture.md` for the
//! TypeScript-to-Rust mapping.

pub mod ast_utils;
pub mod compatibility_tables;
pub mod converter;
pub mod errors;
pub mod generator;
pub mod nodes;
pub mod parser;
#[cfg(feature = "tokio-pipeline")]
pub mod pipeline;
pub mod tokenizer;
pub mod utils;
pub mod validator;
pub mod version;

pub use version::VERSION;
