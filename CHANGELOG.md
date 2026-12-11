# Changelog

Release sections are verbatim GitHub Release notes. Each release PR adds
exactly one `## X.Y.Z` or `## X.Y.Z-beta.N` section before an unprefixed
protected tag is pushed.

## Unreleased

### Added

- Initialize the Rust library scaffold for a future AGTree implementation.
- Pin Rust 1.100.1 and add Linux x86_64/AArch64 repository and toolchain CI.
- Add contributor, agent, architecture, and security documentation.
- Add AGTree v5-style `RuleParserPipeline`, `FilterListPipeline`, scanner,
  generator, converter, validator, and raw-text converter entry points.
- Add AST discriminants, `Rule::Raw`, `AstNode`, value/list semantics, syntax
  flags, and read-only walker `walk`/`find`/`find_last`/`find_all` APIs.
- Add explicit `Platform`/`PlatformGroup`/`PlatformRegistry` definitions with
  custom inheritance, group expansion, independent syntax-feature support,
  typed conflicts, and fail-closed queries.
- Add parser capacity/reset and typed capacity-overflow contracts plus v5-style
  compatibility-table `has`/`get`/`supports`/`query`/`query_all` APIs.
- Add first-class available/unavailable AdGuard, uBlock/UBOL, Adblock Plus MV3,
  and wBlock runtime targets, descriptor-expanded catalog groups, wBlock syntax
  compatibility, and `AdblockProduct::WBlock`.
- Add dependency-free `regex` context/profile descriptors and the
  `validator::regex` classifier with context-specific slash-literal
  extraction, byte-relative spans, structural/capability diagnostics, and
  independently configurable ECMAScript, RE2, Go, Rust, WebKit, and opaque
  static profiles.
- Add exhaustive platform/context regex pipelines, custom/group regex
  overrides, metadata-authored regex scriptlet roles, target-aware validation
  across parsed AST regex contexts, and `UnsupportedRegex` conversion errors.
- Add a separate behavior-only regex oracle source contract, strict JSONL
  recognize/compile/translate/match protocol runner, focused fake, and
  scheduled credential-free conformance workflow without Cargo or runtime
  dependencies.
- Add pinned uBlock Origin MV2 and uBOL MV3 parser, compiler, DNR translation,
  and request/domain/header/replacement observations while preserving
  browser-only DNR application as an explicit unavailable stage.
- Add distinct AdGuard tsurlfilter JavaScript, re2-wasm DNR, Go urlfilter, and
  Safari 26 conversion observations with exact Node, Go, and Swift runtime
  pins and no CoreLib equivalence claims.
- Add separate ABP JavaScript, MV2 matching, current MV3 conversion, and pinned
  abp2dnr native Chromium-RE2 observations without inventing an Opera engine or
  Firefox MV3 product.
- Add wBlock WBE parser/lowering, runtime-engine, and WebKit-simulator
  observations with exact Rust and Node runtime pins and explicit
  WebKit-compiler availability limits.
- Add a composite Brave oracle requiring Brave Core, the exact vendored
  adblock-rust release, and Brave's resource bundle while separating native
  request/resource evidence from iOS content-blocking translation.
- Add Brave desktop/mobile preregistered targets, product identity, groups,
  paired uBO/ABP compatibility bridges, Rust regex behavior, and explicit
  fail-closed handling for dynamic Brave-only resources.
- Add a separate Firefox ETP oracle for its in-tree adblock-rust fork and
  Content Classifier network path without inheriting Brave resources.
- Add Firefox desktop/Android preregistered targets, product identity, groups,
  Rust ETP regex behavior, and explicit no-Brave-resource capability bounds.
- Integrate pull-request oracle smoke checks, full source-backed suites,
  normalized failure artifacts, and an explicit cross-engine behavior matrix.
- Refresh the pinned uBlock/uBOL, tsurlfilter, Eyeo, and wBlock behavior
  references and keep shared uBlock source-contract workflows synchronized.

### Changed

- **BREAKING:** expose `FilterList::children`, `RawSource`, semantic
  `RawRule`, and the curated v5-style crate-root API.
- **BREAKING:** conversion and validation accept registry-aware platform
  contexts; built-in `SpecificPlatform` values remain internal/generated
  compatibility bridges rather than the primary public target model.
- Keep the original 18-bit compatibility mask as a generated-data bridge while
  target identity, availability, accepted/output syntax, and exact regex-domain
  capability come from runtime platform descriptors.
- Validate regex structure and stage support in-place instead of treating the
  analyzer as a standalone API; unresolved or opaque target behavior becomes a
  validation warning and a conversion failure.

### Fixed

- Validate regex domain entries in `$domain` values on supported AdGuard and
  uBlock Origin platforms, including mixed domain lists and cosmetic-rule
  conversion without treating `|` inside a regexp as a list separator.

## 0.0.1-beta.1

- Initial beta publication of the implemented shared AST, parser/generator,
  conversion, compatibility-aware validation, walker, and bounded Tokio
  filter-list pipeline.
- Establish immutable-tag, GitHub-draft, and OIDC crates.io publication
  automation with reproducible staged package verification.
