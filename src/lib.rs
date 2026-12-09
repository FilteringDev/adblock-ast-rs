//! Rust AST toolkit for adblock filter lists.
//!
//! This repository is currently a scaffold for a Rust implementation of the
//! responsibilities provided by AGTree. The public module layout is available
//! so that parsing, generation, conversion, validation, and compatibility
//! work can be developed independently, but no adblock rule behavior is
//! implemented yet.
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
