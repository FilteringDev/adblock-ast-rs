//! Rust AST toolkit for adblock filter lists.
//!
//! The crate currently provides owned AST, typed diagnostics, lexical
//! primitives, and strict/tolerant parser-to-generator behavior for AdGuard,
//! uBlock Origin, and Adblock Plus scriptlet rules. Comments, network rules,
//! other cosmetic bodies, conversion, and compatibility validation remain
//! unimplemented.
//!
//! See [`CONTRIBUTING.md`](https://github.com/FilteringDev/adblock-ast-rs/blob/main/CONTRIBUTING.md)
//! for development requirements and `docs/architecture.md` for the planned
//! TypeScript-to-Rust mapping.

pub mod ast_utils;
pub mod compatibility_tables;
pub mod converter;
pub mod errors;
pub mod generator;
pub mod nodes;
pub mod parser;
pub mod tokenizer;
pub mod utils;
pub mod validator;
pub mod version;

pub use version::VERSION;
