# Architecture

## Goal

The crate implements an admitted, tested subset of the user-visible
responsibilities of the TypeScript AGTree package with idiomatic Rust. The
TypeScript package defines a behavior reference, but it does not prescribe
Rust object shapes, ownership, allocation, or error implementation. Full AGTree
parity is not claimed; constructs without focused Rust evidence and an
admitted reference contract remain unsupported or unclaimed.

For the v5 public-surface redesign, the reviewed design-only snapshot is
`release/agtree-v5` commit
`7828893091d4a8e2198ed6f126d3e979bcaf6607` (`5.0.0-alpha.0`). Generated
compatibility-data provenance remains governed independently by the exact
commits/blobs in `tools/reference-sources.toml`; a public API reference does
not silently change copied metadata or become the behavior/compatibility
authority. The ordinary AST, parser, generator,
converter, and validator baseline is separately pinned at
`0df6bfec6a1321499de025486a16851a90a59fe3`. A later AGTree 5.x checkout is not
called equivalent without a reviewed behavior fixture and a deliberate pin
change; source and exact tests outrank stale upstream README prose.

The AdGuard adapter stays at that source boundary: ts-node loads only the
selected selector/query and CSS-rule/style-block parser/model entrypoints, and
a minimal headless document supplies parser globals. The selected-blob manifest
records each loaded entrypoint actually used by the adapter. It never calls
query evaluation or the ExtendedCss application controller. Its observations
therefore describe parser acceptance, AST aliases/actions, canonical selector
shape, and analysis errors rather than DOM matching.

The uBO adapters stay at the compiler/analysis boundary. MV2 and uBOL share
the pinned `AstFilterParser`, but uBOL supplies `nativeCssHas: true`; analysis
then reads the exact admitted runtime operator map without executing DOM
tasks. This preserves the observed fact that `content()` compiles for both
parser paths but is absent from uBOL's runtime map. The uBOL child `uBlock`
Gitlink is verified rather than implicitly downloaded.

ABP retains two facts: `Filter.fromText` admission and
`ElemHideEmulation.parseSelector` runtime validation. Its `recognize` adapter
stage observes only the former; later stages invoke the latter, and derived
operator lists do not claim to serialize canonical ABP text. Brave's adapter
instead verifies the exact Brave Core/adblock-rust 0.14.0 consumer pair,
including the identical vendored cosmetic blob, then builds a temporary
worker and reports typed `CosmeticFilterOperator`/action enums without claiming
canonical text. Brave iOS's content-blocking conversion remains separate from
its native cosmetic-resource engine path. Neither adapter translates its
observation into a universal result. GitLab ABP materialization follows the
existing exact-clone exception while the same clean, exact-blob, runner-temp,
and manifest-only environment rules still apply.

wBlock observes `ParsedLine::Rule(Cosmetic)` and the `CosmeticBody` enum rather
than reimplementing its parser. Its results distinguish `Hide`, `Procedural`,
and `Style`; runtime-required issues are not treated as parser failure.
SafariConverterLib remains a conversion oracle: `advancedRulesText` proves
classification into the advanced path, while native Safari rule counts prove
only the simple conversion boundary. Neither result asserts WebKit compilation
or browser application. Its admitted syntax validator proves balanced ASCII
character ranges for the Apple content-blocker profile. AdGuard Android's
content-blocker identity has no corresponding Safari/WebKit consumer pin and
therefore remains unsupported for that pipeline.

The final conformance workflow keeps per-product JSONL reports in runner
temporary storage and aggregates only adapter/stage counts with
`extended_css_matrix.py`. `observed` means an admitted successful observation,
`unsupported` means the product explicitly rejected the stage, and
`unavailable` is reserved for advanced behavior outside the oracle boundary.
Source paths, raw stderr, third-party code, and individual AST dumps are not
part of the matrix output.

## Conformance evidence and pin audit

The implemented stack supports five distinct contracts:

| Evidence | Meaning in this crate | Not implied |
| --- | --- | --- |
| Parse/normalize | The owned Rust AST parses, retains, validates, and generates admitted syntax; optional oracle adapters report product parser or normalizer facts | Engine installation, execution, or matching |
| Static compatibility | Generated and independently authored catalog rows answer product/platform and feature queries | A runtime or browser result |
| Engine observation | A bounded optional adapter observes one exact headless parser, compiler, translator, matcher, or simulator stage | The behavior of another engine or distribution stage |
| Host runtime | `extended_css_runtime` evaluates typed operations through caller-supplied DOM capabilities and `runtime_handoff` returns typed wBlock/Safari delivery plans | That a browser performed the plan, or that a handoff is executable by itself |
| Browser/platform execution | Not implemented by this crate or its oracle tooling | Passing syntax, simulation, or host-planning stages cannot fill this gap |

The preceding ten conformance implementation layers reconcile to the public
surface as follows:

| Layer | Implemented correction | Final public boundary |
| --- | --- | --- |
| 1. Corpus audit | Bounded local parse/generate/validate audit of clean external filter-list worktrees | Aggregate parser corpus evidence only; moving corpora have no normative pins |
| 2. Procedural syntax | Source-aware extended-CSS parser and owned procedural AST | Recognition and normalization, not DOM support |
| 3. Product validation | Exact dialect/operator/action validation through the registry | Static support diagnostics, not engine invocation |
| 4. HTML conversion | Proven uBO/AdGuard text-selector bridges with fail-closed lossy cases | Only the documented target transforms |
| 5. Host runtime semantics | Product profiles, explicit host-owned extended-CSS action plans, wBlock raw-JavaScript handoffs, and AdGuard Safari list plans | In-process host planning, not embedded browser execution, JSON, or fake filter syntax |
| 6. Resource provenance | Exact independently authored resource-name and argument-role records beside copied MIT metadata | No GPL/MPL implementation or payload import; unknown Brave resources fail closed |
| 7. Regex boundaries | Context-specific, ordered consumer/stage profiles with availability diagnostics | Static classification only; external stages and browser application stay distinct |
| 8. Brave consumer constraints | Exact paired parser/resource boundaries, including HTML/action rejection, style safety, and scriptlet/redirect lookup | No MPL implementation or payload import, browser execution, or names absent from the reviewed catalog |
| 9. Consumer hosts cardinality | Source-reviewed Brave/wBlock one-host admission after IP at validation/conversion boundaries while the owned AST remains multi-host; Brave rejects localhost/single-label names and wBlock applies its lowercase redirect/name grammar | No parser restriction, copied consumer implementation, Firefox hosts admission, or browser execution claim |
| 10. Brave resource pairing | Exact 68-name `adblock-resources` manifest paired with reviewed Brave Core and `adblock-rust` through focused redirect/scriptlet name lookups | Independent name-only facts only; payloads and per-scriptlet argument contracts remain unknown |

The 2027-01-01 stacked closeout closes every layer ending at PR #132's
`4e86aa9`:

| PR layer | Fixed closeout behavior | Evidence boundary |
| --- | --- | --- |
| 1. Hardened cache audit | Inventories 40 repositories/worktrees/bare caches/Gitlinks and observes seven committed Gitlinks without following worktree metadata | Committed objects only; dirty or moving `HEAD` state does not change a pin |
| 2. Committed-HEAD contracts | Covers 18 cases and 56 checks across eight exact source `HEAD`s and five products | Parser, static, engine, typed host, and browser outcomes are independently labeled |
| 3. Conversion alignment | Keeps exact AdGuard length bridges and lossy no-ops, and lowers the exact wBlock domain-scoped script text shape to `remove-node-text` | Owned parser/converter behavior; still-unfixed semantic xfails remain explicit |
| 4. Engine resource alignment | Fixes uBO/uBOL 100 scriptlet and 51 redirect facts, Brave 68 redirect/scriptlet names, wBlock 150 scriptlets/112 redirects, consumer hosts cardinality, exact modifier stages, and wBlock DNR trust/conflict rejection | Static catalog/validation/conversion; no engine or browser promotion |
| 5. Typed runtime handoffs | Returns source-aware wBlock raw-JavaScript handoffs and typed AdGuard Safari affinity/advanced list plans | Host-owned data only; no JSON manufacture, DNR installation, or JavaScript/browser execution |
| 6. Brave 0.14 pair refresh | Requires Brave Core `ee3f4559181dc725b552a1b95bb40cbac80e1eb7`, vendored `adblock-rust` `c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9`, and resources `f86113be156df2728634820d8b53fbda6d7da84f` together | Headless engine/serializer observations only; descendant upstream and Brave browser/iOS execution are unavailable |

The committed-HEAD fixture has 43 passing checks, two explicit semantic xfails,
three source/provenance ledgers, and eight unavailable engine/browser checks.
The remaining ledgers are limited to the unavailable exact uBOL child,
wBlock's separately observed DNR-only URI-transform stage, and post-pin wBlock
cosmetic/compiler drift. They are not pending claims of owned Rust behavior.
The complete sanitized classification and manifest snapshot dates are in
[the cached reference audit](reference-audit.md). The reviewed public source
refreshes and remaining product-specific deferrals are:

| Source | Admitted commit | Manifest snapshot | `HEAD` review | Decision |
| --- | --- | --- | --- | --- |
| Brave `adblock-resources` | `f86113be156df2728634820d8b53fbda6d7da84f` | 2027-01-01 | Exact MPL-2.0, `metadata.json`, and generated `dist/resources.json` blobs add five JavaScript names; focused redirect and scriptlet lookups run through the exact 0.14.0 pair | Admit only the 68 independent name facts. Do not import payloads/MPL implementation or infer argument contracts. |
| Brave `adblock-rust` | `c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9` | 2027-01-01 | Brave Core `ee3f4559181dc725b552a1b95bb40cbac80e1eb7` vendors this exact commit at `v0_14`; selected source blobs, parser/match behavior, and content-blocking translation are reviewed together | Use this exact pair; a descendant upstream checkout is not substituted for the vendored consumer object. |
| uBO/uBOL resources | uBO `c25d489eaa34bf97d1188d5cf0ac1b0de0e76452`; uBOL parent `5705e9eec17ee113608b48526857cb5f2dc73bca` | 2027-01-01 | The reviewed committed registrations produce 100 scriptlet and 51 redirect names for both static target surfaces | Fix those owned catalog counts and representative aliases/trust facts; the exact uBOL child checkout remains unavailable for engine execution. |
| Typed host handoffs | wBlock `f00169f643a6b550c411697a0708e7f1cb0370b8`; Safari `aad394473df70a18e92c6ade5bb90e6cc8af4df6` | 2026-12-18 | wBlock's list-trust raw JavaScript and Safari affinity/advanced source-stage facts are covered by focused Rust plans | Expose typed host-owned data only; do not serialize DNR/browser JSON or execute JavaScript, WebKit, or Safari. |
| uBlock network | `092e026a64b2e35afddd4c44bb02c65800e242b7` | 2026-12-18 | `2025c1699cb1dbdc317713e44b942db64af60143` changes the selected `static-net-filtering.js` blob while selected procedural parser/runtime blobs remain exact | Keep the admitted regex/network pin until matching and DNR behavior is reviewed; do not infer drift from cache movement alone. |
| AdGuard Safari extended CSS | `aad394473df70a18e92c6ade5bb90e6cc8af4df6` | 2026-12-18 | The exact selected grouper blob covers bare affinity closes and current `!#safari_advanced` gating | Admit behavior-only evidence; generated compatibility and browser execution claims remain unchanged. |
| AdGuard Scriptlets | `f7bbcc42553d8398e6a8780ef885848172f70dd5` | 2026-12-10 | The exact selected helper shared by non-trusted cookie/storage scriptlets is covered by focused cases at that object | Admit independently authored shared limited-value facts through the generated compatibility source model. |
| AdGuard syntax documentation | `d02b3373b231fbe2ac34e967d1d8b5278d3d63bc` | 2026-12-09 | The selected document changed with product-specific `$reason`, exception-precedence, MV3 removal, and include descriptions | Refresh the exact documentation source while deferring generic semantic, compatibility, and conversion claims. |

The selected-pin checks establish content identity, not that a newer public
revision is equivalent. Pin freshness is intentionally advisory: a moving
`HEAD` never changes generated data, oracle expectations, or support claims
without a reviewed source/fixture regeneration.

Conservative deferrals are explicit:

| Topic | Fixed/implemented behavior | Deferred claim |
| --- | --- | --- |
| `$reason` | Generic network lexical retention and some exact consumer spelling-stage rows can identify the modifier | No generic value semantic, cross-product compatibility, semantic validation, or conversion contract; product-specific source rows do not broaden that boundary |
| MV3 `$removeparam` | AdGuard/uBOL and ABP MV3 regex contexts fail closed; wBlock Safari extensions remain a separate non-MV3 source/Rust/opaque path with a WBE DNR-drop observation | No generic MV3 support or host-browser application claim |
| Safari version | Admitted SafariConverterLib observations configure the Safari 26 target with the exact source and Swift runtime; the wBlock CLI explicitly names its `18.0` translation target | Adapter target options do not prove a host Safari/WebKit version, installation, or execution result |
| uBOL child | The parent repository and selected parent blobs are reviewed; the owned 100-scriptlet/51-redirect catalog is fixed | The exact nested child Gitlink checkout is unavailable, so this closeout does not claim uBOL engine execution |
| wBlock post-pin drift | The owned Rust lane split, trust gates, DNR action conflicts, 150 scriptlets, and 112 redirects are fixed | Cosmetic/compiler blobs changed after the reviewed pin and remain deferred until their exact behavior is reviewed; cache ancestry does not lift the pin |
| Browser/platform evidence | DNR installation, `WKContentRuleListStore`, WebKit, Chromium, Gecko, Safari, Firefox, Brave, and other browser/platform execution remain unimplemented and unavailable | No headless compile, simulator, static profile, adapter observation, or host action plan is promoted to browser/platform execution |
| AGTree gaps | The owned AST, parser, generator, converter, validator, and adapters cover only focused admitted fixtures | Any TypeScript behavior without an independently reviewed Rust contract remains unsupported or unclaimed; upstream presence is not parity evidence |
| Local corpus workflow | Explicit clean roots, read-only drift comparison, bounded aggregate reports, and optional user-local pins | Not normative compatibility/browser evidence, a reference oracle, or an engine-matching test; absent roots are unavailable |

The public API follows the conceptual AGTree v5 split:

```text
crate root
  ├── RuleParserPipeline / FilterListPipeline
  ├── RuleGenerator / FilterListGenerator
  ├── RuleConverter / RawRuleConverter / FilterListConverter
  ├── RuleValidator / ModifierValidator
  ├── diff_updates (`Diff-Path` metadata, RCS patching, and exact digests)
  ├── Platform / PlatformGroup / PlatformRegistry
  ├── owned AST vocabulary
  └── walker

parser::StructuralRuleParser + RuleClassifier  (composition surface)
                                      │
                                      ▼
                         owned AST values + AstNode
                           │             │
                           │             ├── generator
                           │             ├── converter
                           │             └── validator
                           └── walker
```

This is an idiomatic mapping rather than a TypeScript wire-format promise. The
Rust root exports an allow-list, parser sub-composition does not expose typed
buffer layouts, and operation errors remain typed `Result` values.

## Responsibility map

| AGTree responsibility | Rust ownership | Initial scope |
| --- | --- | --- |
| AST node definitions | `nodes` | Owned rule/comment/cosmetic/scriptlet/network/host contracts implemented; source-aware extended-CSS rule/operator/action/argument model added independently of existing raw cosmetic bodies |
| AST mutation and helpers | internal `ast_utils` | Shared converted-rule source clearing implemented |
| Rules, comments, cosmetic rules, network rules, and filter-list parsing | `parser` | Comment/raw cosmetic/scriptlet/network/host/empty/invalid slice implemented; additive extended-CSS selector parser composes cosmetic envelopes with ordered native/procedural components |
| Rule and filter-list generation | `generator` | Comment/raw cosmetic/scriptlet/network/host/empty/invalid slice implemented; structured extended-CSS generation shares native selector and cosmetic-envelope serializers |
| Raw and AST conversion | `converter` | Owned rule/filter-list conversion to concrete supported platforms, including bounded one-to-many scriptlet results |
| Compatibility validation | `validator` | Read-only rule/filter-list validation, modifier/scriptlet contracts, selector syntax, trust, and conservative JSONPath diagnostics implemented; extended-CSS operator/action rows are now registry-queryable |
| Regex context and static profile descriptors | `regex` | Dependency-free contexts, dialects, capabilities, policies, and configurable profiles implemented |
| Regex syntax extraction and classification | `validator::regex` | Dependency-free context extraction, byte spans, structural diagnostics, ordered profile classification, and audited procedural-argument extraction implemented |
| Modifier, redirect, and scriptlet support data | `compatibility_tables` | Generated static metadata, provenance, platforms, and query APIs implemented |
| Token streams and filter-list line scanning | `tokenizer` | Borrowed UTF-8 token and line iterators implemented |
| Categorization and shared lexical primitives | `utils` | Whitespace, escaping, quote/regex search, and split helpers implemented |
| Syntax, generation, conversion, and validation errors | `errors` | Typed diagnostic contracts implemented |
| Bounded async stream processing | `pipeline` | Default-feature-gated Tokio pipeline implemented |
| Differential-update metadata, patches, digests, application, generation, and orchestration | `diff_updates` | Synchronous `Diff-Path` recognition, strict filename/reference validation, source facts, duplicate selection, expiry analysis, bounded RCS patch parsing/serialization, structural summaries, pure-Rust exact-byte SHA-1/SHA-256 verification, transactional byte-faithful RCS application, bounded deterministic exact-snapshot generation, and a transport-agnostic request/response processor implemented |
| AST traversal | `walker` | Read-only depth-first walk/find API implemented |
| Public parser/generator facades | `parser`, `generator` | AGTree v5-style pipeline/generator types implemented |
| Platform and capability definitions | `compatibility_tables` | Built-in/custom immutable registry and per-feature support implemented |
| Package version | `version` | Implemented as a crate constant |

## Core dependency direction

The intended dependency direction is:

```text
tokenizer -> parser -> nodes
                 |
                 v
          AST utilities/walker -> generator
                 |
                 +-> converter
                 +-> validator <- compatibility tables
                                      ^
                                      └── PlatformRegistry
```

`parser` constructs typed AST values. `generator` serializes the same values.
Converters should transform AST values instead of embedding another parser.
Validators consume AST values plus compatibility data. Lower-level utility
modules must not depend on a higher-level parser or converter.

The additive `ExtendedCssRule` wrapper keeps existing public cosmetic struct
layouts unchanged. Its ordered selector components alternate existing native
selector ASTs with typed procedural operators and final actions. Unknown
spellings remain owned source values until a parser or compatibility layer
admits their semantic meaning, and nested arguments remain visible to the
walker through `ExtendedCssArgument`.

`ExtendedCssParser` deliberately composes with the existing cosmetic envelope
parser rather than changing `Rule` or adding required fields to current cosmetic
structs. It reparses only the retained selector value, emits typed
operator/action arguments, and preserves the existing `Rule` parser result for
callers that do not opt into extended-CSS values. Native selector segments are
delegated to the existing selector parser; nested arguments use the same
bounded parser with an independent depth ledger.

`ExtendedCssGenerator` is the inverse semantic boundary. It delegates native
selector segments and the outer cosmetic pattern/separator to existing
generators, while rendering typed procedural arguments and action ordering
from the new owned model. Body-level media/declarations are routed through the
existing CSS-injection generator, whereas inline procedural actions remain in
the extended selector stream.

`compatibility_tables::extended_css` is the closed-world contract for the
operator/action vocabulary. Each canonical row records accepted aliases,
argument shape, required/empty argument state, placement, and host runtime
needs. Product dialect support and explicit removal remain separate from the
syntactic parser. `SyntaxFeature::ExtendedCssOperator` and
`ExtendedCssAction` allow concrete/custom platform registries to inherit or
override support independently from generic selector-dialect admission.

`ExtendedCssValidator` remains a semantic consumer of the same AST. It never
calls the extended-CSS parser or generator. It validates source-dialect facts,
then independently queries the selected registry's exact operator/action
feature, so custom overrides do not erase the product evidence recorded by the
catalog. Typed regex arguments are analyzed with the selected procedural
profile from a slash literal assembled from the semantic pattern, avoiding
the old hard-coded full-selector scan as the authority.

`ExtendedCssConverter` is intentionally additive to the existing `Rule`
converter because the standalone extended model does not change existing
`CosmeticRule` layouts. It converts nested operator arguments recursively,
queries exact target feature tags, normalizes only catalogued spellings, and
bridges uBO actions to/from braced AdGuard/ABP declaration bodies only when
every selector branch carries the same action. The converted value is
validated and generated before return; unavailable, unknown, or lossy target
facts fail closed.

`extended_css_runtime` is a separate dependency-free semantic boundary. Its
generic `ExtendedCssDomAdapter` supplies native selector scope, relationships,
text, attribute/property/CSS values, regex, path/media, XPath, and shadow
queries behind explicit runtime capability tags. The evaluator consumes only
typed AST operations, recursively bounds nested selectors, preserves
AdGuard/uBO branch-list differences, and returns action plans instead of
mutating a host. Product-specific observer/action execution remains in the
overlay layer rather than being inferred from static parsing.

Runtime profiles are orthogonal to the syntax AST: they select branch-list
semantics and product-only admission for `others`, `content`, and
`watch-attr`. uBOL is represented separately from uBlock despite sharing the
parser dialect. `SpecificPlatform::is_ublock_origin_lite` keeps every MV3
target's static `content()` support disabled, while
`ExtendedCssRuntimeOptions::for_platform` selects the matching Origin or Lite
runtime profile. `watch-attr` produces an `ExtendedCssObservationPlan`, and
`ExtendedCssActionAdapter` performs any explicit mutation after planning.
Application is deliberately host-owned and records only bounded before/after
attempts; the evaluator supplies no hidden DOM observer or rollback claim.

`diff_updates` is an additive consumer of stable `FilterList` metadata rather
than a new rule family or asynchronous pipeline stage. Its parser validates
only the admitted relative-reference and patch-filename grammar, while its
analysis selects zero or one `Diff-Path` header and computes checked expiry
facts when a caller supplies time. Exact header, rule, value, component spans,
and raw metadata remain available independently of generation.

The same responsibility separately owns RCS wire inspection. Bare patches
have one unsigned block; directive-framed blocks retain the ordered known and
unknown fields needed for forward-compatible generation. A directive's
`lines` field is an LF-byte count and is the only batch-boundary authority.
Add commands consume exactly their declared payload count, including records
that resemble `a`, `d`, or `diff`, and a required final unterminated payload is
retained explicitly. Strict parsing fails on framing, operation, or duplicate
recognized-field errors; tolerant parsing retains block/record diagnostics and
marks affected blocks inapplicable. Patch generation serializes this owned AST
and optionally reuses exact raw input, but it is not snapshot diffing.

An independent behavior-only manifest in `tools/diff-update-sources.toml`
admits DiffBuilder, FiltersDownloader, FilterListManager, and the public
`diffupdates` protocol text. These sources expose a product-profile distinction
that the generic Rust contract must not hide: the public specification requires
a relative `Diff-Path`, while DiffBuilder resolves an absolute URL as an
absolute URL and current downloader/FilterListManager consumers delegate or
scan permissively. Their directive consumers primarily scan for `diff` lines,
whereas Rust uses the declared `lines` field as the block boundary. The checked
consumer matrix records these observations without importing implementation or
turning a permissive consumer path into the generic Rust policy.

Application is a separate ownership boundary inside the same module. It first
requires a completely applicable parsed AST and validates duplicate names,
directives, original-coordinate monotonicity, ranges, and configured resource,
input, output, line, and edit capacities. Each candidate is assembled into a
private owned byte buffer. Base LF, CRLF, CR, final unterminated bytes, and
non-UTF-8 bytes are copied verbatim; payload records contribute only their
exact parsed text and EOL. A checked signed moving offset maps original RCS
coordinates to the evolving output. `dN C` deletes original lines beginning at
`N`; `aN C` inserts after original line `N`, including the admitted zero
position at the start.

Digest expectations are parsed only after structural candidate construction.
Every present `checksum` and `sha256` is compared against the
exact candidate bytes and every comparison must match. Unsigned blocks have an
empty verification. `AppliedDiff` therefore contains one owned output and its
verification, but is returned only after the candidate succeeds. Named batch
selection is exact, duplicate patch or installed names fail, absent resources
are ignored, and a failed matched resource discards every local candidate in
the transaction. No patch application parses filter rules or resolves, joins,
downloads, reads, writes, or schedules anything.

`DiffUpdateProcessor` is the only URL-aware composition layer. It admits only
HTTP(S) installed URLs with an explicit host and rejects caller URL user info,
queries, fragments, percent escapes, backslashes, Unicode, and ambiguous
authority forms. A validated `Diff-Path` is resolved against the installed
resource URL, the resulting path is canonicalized, and the fragment remains a
separate exact batch selector. The processor deduplicates only identical
canonical fragment-free fetch URLs and tracks visited canonical URLs and
depth independently for each logical installed resource.

Processor transitions are synchronous values: poll returns an immutable
`DiffUpdateFetchPlan`; the caller later supplies
`DiffUpdateFetchResponse`, its clock, and its persisted `next_full_sync`.
The response copies the plan's `request_id`; a stale or foreign identity is
rejected without consuming the active plan.
There is no trait callback, executor, network client, scheduler, filesystem,
or process access. Each response batch is parsed, applied, digest-verified,
and analyzed through the existing filter-list parser before any candidate is
committed. The updated batch must retain one valid matching `Diff-Path`.
All chain candidates are held privately and are exposed only at terminal
success. A 404, empty 200, or 204 rolls back to the complete installed batch
and schedules no earlier than 30 minutes after caller time. Unexpected
failures retain their typed root cause and schedule full sync at the
caller-provided time. Cycles, repeated URLs, per-resource chain bounds,
timestamp arithmetic overflow, and missing/invalid/duplicate post-patch
metadata all use the same no-partial-commit fallback.

`PlatformRegistry` is an immutable, explicitly supplied compatibility layer.
It has no process-global mutable registration state. A custom concrete
platform inherits one registered base and can override independently tagged
syntax features and regex contexts; custom groups expand to per-platform
support rather than a Boolean folded across mixed members. Group regex
overrides take precedence over registered custom overrides, but never change
availability. Conversion requires a concrete resolved platform, while group
queries are used to inspect capability sets. Undefined support fails closed at
validation/conversion boundaries.

`regex` owns dependency-free context, dialect, capability, policy, and profile
descriptors so compatibility data can consume them without depending on the
validator. `validator::regex` imports and re-exports those descriptors for the
existing public paths, while retaining the sidecar analyzer rather than
becoming a parser or execution engine. Its context table selects the few
accepted regex envelopes (network/domain items, header values, substitutions,
JSONPath/scriptlet/procedural positions, and `:matches-path(...)` arguments)
instead of scanning arbitrary slash-containing text. It records original
half-open UTF-8 byte ranges and separates malformed structure from static
profile support.

`compatibility_tables::regex` owns the platform/context catalog. It supplies
ordered `RegexStageProfile` values for all 48 known targets and all 13
contexts, representing pipelines rather than one "effective engine." JavaScript
source may be followed by declarative-network RE2. ABP MV3's native RE2 stage
uses an ABP2DNR-specific profile and `CapacityUnverified` availability instead
of presenting static syntax acceptance as browser acceptance. wBlock
content-blocker profiles order source recognition before WebKit translation;
Safari-extension network patterns retain the same two-stage boundary. Only
runtime-owned cosmetic-domain/scriptlet/procedural contexts retain the separate
pinned Rust runtime profile, because WBE does not provide a generic network
regex fallback. Content-blocker targets also reject scriptlet and raw
JavaScript rule families. Brave and Firefox keep distinct consumer-owned Rust
profile snapshots. JavaScript procedural/scriptlet paths remain separate, and
AdGuard CoreLibrary is explicitly opaque. Available targets always have a
resolved entry while unavailable identities always return `Unsupported`.
`PlatformRegistry`, `PlatformDefinition`, and `PlatformGroupDefinition` store
custom overrides without process-global state. Regex behavior is resolved per
concrete platform and `ValidationOptions` exposes the concrete query.

Network modifier support for uBO/uBOL, Brave, Firefox, and wBlock is a
separate independently authored catalog. It records exact spellings and
provenance at a consumer's source and delivery stage rather than deriving one
consumer from the union of uBO and ABP MIT rows. The stage families are
`Source`→`Mv2` for uBlock Origin MV2, Brave, and Firefox; `Source`→`Dnr` for
uBOL; and `Source`→`WebKit` for wBlock. WBlock Safari extensions select
`Source`→`SafariDnr` only for `redirect`, `removeparam`, and `uritransform`;
their other modifier paths remain on the WebKit family. `modifier_support`
returns those ordered static states; ambiguity and unknown support fail with typed query
diagnostics. Aggregate support is usable only when every required stage
retains the spelling, so a source-recognized modifier dropped by a later
compiler cannot widen into a plain block. These are not MV2, DNR, WebKit, or
browser execution results. The generated AGTree compatibility data remains
unchanged and independently manifested.

WBlock modifier actions are resolved per delivery lane. Ordinary network
admission stays on the exact native WebKit path. On Scripts targets,
`$redirect`, `$removeparam`, and `$uritransform` use the separately admitted
Safari DNR evidence. Redirect names come from wBlock's own 112-name resource
catalog, compared without ASCII case, rather than the AGTree union. Conversion
emits another spelling of the same resource when only that spelling is
admitted. `$uritransform` requires a trusted filter-list context, a regex
pattern on blocking rules, and an empty transform pattern
(`//replacement/flags`), because the rule pattern itself becomes the DNR regex.
Its whole-action combinations and popup/document-level/request-type conflicts
mirror the pinned parser. The Safari DNR path additionally admits only its raw
mapped type/domain/method options, using the transformer's spellings:
`third-party`/`~third-party`, `domain`, and explicit mapped request types.
Negative-only `ping`, `beacon`, `websocket`, popup/popunder, and object types
are accepted only with negation. Parser-only aliases `1p`, `3p`,
`first-party`, `from`, `~1p`, `~3p`, and `~first-party`, plus unmapped `all`
and `reason`, remain fail-closed. Only a statically valid transform on that
lane may bypass the separate WebKit network-regex warning.
The pinned generator uses `$redirect-rule` only when the same list blocks the
request's whole host without an exception there. A single rule cannot prove
that list context, so `$redirect-rule` stays fail-closed here. Native WebKit
targets do not claim redirect semantics merely because the WBE parser
recognizes the action; unsupported actions remain explicit stage failures.
Procedural cosmetics, style/remove actions, and regex cosmetic domains belong
to the Scripts runtime, while native WebKit selectors remain ordinary static hides. HTML filtering and
intentionally raw rules are rejected for wBlock targets rather than returned
without semantic inspection.

The validator maps analyzer output by origin instead of treating every regex
diagnostic as invalid syntax: structural defects are `InvalidValue`, explicit
profile rejection is `UnsupportedPlatform`, and unknown/opaque support is an
`UnverifiedRegex` warning. The ABP2DNR native-capacity boundary is instead an
`UnverifiedRegexCapacity` warning so syntax validity, native memory admission,
and browser application remain separate outcomes. wBlock's WebKit profile
statically admits its source translator's alternation, `d`/`w`, edge `b`,
counted-repeat and identity-escape subset, including the 16-alternative,
32-repeat, and 12-any-repeat bounds. Positive/general lookaround, backreferences,
and over-limit forms are explicit rejections; the shape-dependent top-level
negative-lookahead rewrite remains unverified. Direct AST `Value` spans are
rebased into byte ranges; decoded scriptlet arguments conservatively retain
the whole argument span. The same diagnostics cover network patterns, modifier
and cosmetic domains, header/HLS/removeparam/replace/url-transform values,
`:matches-path`, audited procedural pseudos, JSONPath inline regexes and
needles, and metadata-marked scriptlet arguments.
`ArgumentRole::RegularExpression` is an independently authored role overlay,
not inferred from arbitrary parameter names. Conversion validates both
unchanged and generated output; unknown syntax proof is an `UnsupportedRegex`
conversion error, while the separate native-capacity warning remains a
validation availability outcome.

Built-in `SpecificPlatform` values are semantic target identities, not packed
mask discriminants. Their `PlatformDescriptor` records the concrete product,
availability, native accepted syntaxes, output syntax, and a legacy base with
the corresponding AGTree compatibility bit. `PlatformMask` remains the
generated-data bridge for the original 18 targets, and
`SpecificPlatform::LEGACY_ALL` contains exactly that unchanged set.
`SpecificPlatform::ALL` contains all 46 available built-ins, while
`KNOWN_ALL` adds the two known unavailable Firefox MV3 identities. New groups
expand descriptor identities directly instead of combining legacy mask bits;
`PlatformGroup::Any` intentionally retains its original 18-target expansion.

Available AdGuard/uBlock/ABP MV3 and wBlock content-blocker/Safari targets have
first-class descriptors, as do five Brave Linux/Windows/macOS/Android/iOS
targets. A legacy base only supplies generated modifier,
redirect, and scriptlet rows; product identity, accepted source syntaxes,
output syntax, availability, and exact regex-domain capability remain
descriptor-owned. wBlock is `AdblockProduct::WBlock`, accepts all three
product syntaxes plus Common for source compatibility, and emits uBlock Origin
syntax. The two known unavailable identities stay queryable and registrable
as custom bases but always report feature support as `Unsupported`.
Brave is `AdblockProduct::Brave`, accepts uBlock Origin/Adblock Plus/Common,
uses Rust regex and paired resource evidence, and emits uBlock Origin syntax.
Brave-only resource names outside admitted generated compatibility data remain
unknown and fail closed. Brave Core's iOS wiring is source-reviewed, while the
adapter observes only the paired `adblock-rust` Apple serializer; neither
observation proves iOS installation, WebKit execution, or native iOS matching.
The committed-head factual resource overlay admits 68 paired Brave redirect and
scriptlet names, plus `popup` in Brave source/MV2 modifier stages; the removed
`tag` spelling and shape are unsupported. The committed uBO overlay admits its
100 scriptlet and 51 redirect canonical names for uBO/uBOL targets. Existing
generic rows retain their parameter and redirect metadata, while every name
also carries its committed aliases and exact `requiresTrust` registration fact.
Alias and extensionless lookups resolve to the committed canonical name without
admitting unrelated legacy aliases; extensionless completion is limited to
scriptlets, while redirect canonical names and aliases remain exact. Redirect
priority parsing occurs before `abp-resource:` removal, so a suffixed wrapped
token retains its signed priority. Catalog-only names remain name-only with
unknown argument contracts rather than fabricated roles. The uBO entries each
have an immutable generated manifest identity pointing to the exact registration
blob; this traces all 100 claims to their 26 transitive scriptlet registration
blobs rather than attributing the catalog only to an aggregate file.
Committed uBO trust checks apply only to blocking resources: scriptlet
exceptions, redirect exceptions, and redirect `$badfilter` rules retain the
parser's trust bypass.
These facts are pinned separately in
`tools/committed-head-resource-sources.toml`, so optional oracle adapter pins do
not move with the static catalog.
Firefox has `AdblockProduct::Firefox` and four Gecko desktop/Android targets.
Its in-tree ETP fork uses only the admitted Rust network-regex/runtime path;
Brave resources and cosmetic/redirect/scriptlet support are not inherited.

Runtime I/O is an optional module boundary. Tokio 1.54.1 with `io-util`,
`rt-multi-thread`, and `sync` backs the implemented default-enabled pipeline;
the exact scope and no-default-feature consequences are recorded in
[`dependency-admissions.md`](dependency-admissions.md). No Tokio source or
implementation is loaded by a `--no-default-features` library build.

`pipeline::process_filter_list` incrementally frames CRLF, LF, and CR across
`AsyncBufRead` buffers, schedules bounded `spawn_blocking` chunks, and retains
at most the configured outstanding work and one coordinator reservation.
Completed chunks are reordered by source sequence before coordinator-owned
writes. One reservation is six times the larger line/chunk limit plus the configured
diagnostic byte budget, covering pending line, chunk bytes, parsed/conversion
working space, generated output, and retained diagnostics. Structural token
and per-reservation rule counts are preflighted before parsing, and output is
appended under a twice-source-byte cap. `PipelineOptions` checks the aggregate
budget before I/O and tolerant reports record diagnostics omitted by the
explicit count/byte limits.

Normal explicit cancellation stops new work and joins started blocking jobs
before returning. Reader, writer, and job failures also join active jobs.
Cancellation and writes are cooperative rather than transactional, so a
reader or writer may have observed partial input/output. Dropping the future
cannot execute coordinator cleanup; blocking jobs may finish, but no writer
task is detached.

## External reference isolation

Behavior references are not crate dependencies. Exact public revisions and
selected blob hashes are recorded in `tools/reference-sources.toml`; no
reference checkout is vendored, included by `Cargo.toml`, read by `build.rs`, or
required by normal `cargo` commands.

AGTree's selected MIT-licensed compatibility data is copied as static generated
Rust metadata. Every generated logical row carries the repository, exact
commit, source path, Git blob SHA, license, provenance kind, and data category.
Project-authored scriptlet argument-role and trust annotations are distinguished
from copied MIT data by their own independently authored provenance markers. The standard
library generator accepts an explicitly supplied clean checkout, verifies its
commit and selected blobs, rejects unsupported schema or cross-row aliases, and
supports byte-identical `--check` regeneration. Normal builds and tests use
only `src/compatibility_tables/generated.rs`; they do not consult the reference
checkout. `NOTICE` records the admitted MIT notice.

Local reference tooling accepts only explicitly supplied
`ADBLOCK_AST_*_ROOT` environment variables. It rejects repository-internal,
dirty, or incorrectly pinned roots. `tools/run-with-references.sh` verifies the
roots before launching an optional build or debug command.

The `reference-conformance.yml` workflow checks out public references at pinned
commits with credential-free `actions/checkout` steps, moves them to runner
temporary storage, and exposes only their paths to the tooling. For uBlock,
current parser/resource code and relevant commit history outrank wiki prose.
AGTree provides the MIT-licensed compatibility baseline; GPL-3.0 uBlock and
AdGuard Scriptlets implementations remain behavior references only. The
generated catalog may retain project-authored factual metadata derived from
those pins, with independent provenance, but never their implementation or
resource payloads. Knowledge Base and wiki prose must pass the same
source-license admission before retention.

Regex oracle sources use the separate `tools/regex-oracle-sources.toml`
contract because every admitted repository is GPL or MPL behavior evidence
rather than copyable implementation or compatibility data. Each pin records provider,
checkout URL, adapter identity, source and selected blob SHAs, snapshot,
authority, exact behavior-only admission, and active runtime pins. The manifest
currently covers uBO/uBOL, AdGuard TypeScript/Go/Safari paths, Brave's paired
Core/engine/resources input, Firefox's ETP consumer fork, Eyeo ABP paths, and
wBlock; it does not admit
CoreLibrary. Composite adapters declare one named group with multiple exact
roots so a partial Brave checkout cannot become engine-only evidence. Required uBOL, RE2, and Abseil
Gitlinks are exact child revisions rather than top-level sources.

`tools/reference_check.py` validates this manifest without environment
variables, verifies explicitly supplied clean roots without downloads, and
checks selected blobs plus exact clean submodule HEADs. GitHub and GitLab
checkouts remain outside the project. `tools/run-with-regex-oracles.sh` is the
local gate for a supplied debug command, while the scheduled/manual
`regex-oracle-conformance.yml` workflow materializes sources in
`RUNNER_TEMP` and runs the protocol fake plus pinned headless uBO/uBOL
adapters. Normal Rust builds, tests, and the published package do not depend on
these roots or on any engine adapter.

Extended-CSS conformance has a separate exact-pin manifest and JSONL stages
(`recognize`, `parse`, `normalize`, `analyze`). Its checker reuses the common
clean/blobs/submodule verifier but applies an independent workflow contract:
source repositories appear only in pinned `actions/checkout` steps, staging is
moved to `RUNNER_TEMP`, and no checkout or stderr/artifact source is uploaded.
The parser model and runtime tests remain ordinary Rust tests; oracle output is
behavior evidence, not a crate dependency or generated compatibility data.

The uBO layer keeps upstream JavaScript loading outside the repository and uses
only thin entrypoints from the pinned checkouts. The MV2 adapter observes
parser, compiler, request/domain/header engine, replacement-parser, and stock
DNR stages. The uBOL adapter observes parser, JavaScript compile, custom
conversion, and embedded-uBO stock conversion separately. Node `.mjs` entries
are selected without shell execution, and exact Node.js 26.14.0 is recorded
with both manifest pins. Browser RE2 validation/application remains unavailable
here: the adapter intentionally rejects a `match` request rather than
translating headless custom conversion into browser evidence.

uBO and ABP network/domain regex envelopes are committed only when the first
and last bytes are `/`. A trailing flag spelling such as `/abc/i` remains a
plain filter string and does not enter MV3 regex validation; slash-literal
flags remain available in admitted scriptlet, header, replacement, procedural,
and JSONPath contexts.

The generated scriptlet catalog supplements the older MIT baseline only with
independently authored uBO trusted-resource facts from the pinned
`scriptlets.js` admission that current uAssets rules exercise. These records
keep variadic suffix arguments, parameter roles, and trust requirements
distinct; they do not contain GPL implementation text or payloads.

AdGuard `set-cookie`/`set-cookie-reload` and local/session-storage value
constraints are separately admitted from the pinned Scriptlets helper into the
independently authored compatibility source model, then rendered by the
repository generator. The owned validator applies the shared keyword set,
exact aliases, one pair of double quotes, signed -32767..32767 integers, and
storage-only `[]`, `{}`, `""`, empty, and `$remove$` values. The facts are
syntax- and product-specific, do not constrain uBO, Brave, or trusted
scriptlets, and do not promote a newer uncached snapshot.

The reviewed wBlock parser contributes a separate uBlock-syntax value
contract for non-trusted cookie and local/session-storage scriptlets. It uses
the exact ASCII folding, `emptyArr`/`emptyObj`, storage-only empty/remove
values, and signed bounded-integer facts from the pinned parser. Raw
JavaScript in wBlock's reviewed parser uses the one list-level `trusted` bit:
raw `#%#` and trusted-only scriptlets are removed from untrusted input before
runtime delivery. The public raw-JavaScript handoff therefore requires trusted
filter-list provenance, but not resource eligibility; there is no text
serialization and native content blockers reject it. wBlock trusted-only
scriptlets retain the crate's separate resource-eligibility requirement.
AdGuard-style `set-attr`/`prevent-innerHTML` gates are not inherited by the
corresponding uBlock-style spelling. Ordinary conversion still rejects raw
JavaScript when no proven filter-text output exists.

AdGuard raw JavaScript and scriptlet-injection rules have the same two trust
permissions at validation time, independently of a scriptlet's individual
metadata. AdGuard exception rules remain non-executing and do not acquire that
requirement. Hosts-format rules are admitted only for the reviewed Brave and
wBlock consumers; the owned parser and AST may retain multiple hostnames, while
those consumers enforce their one-host boundary.

The committed-head AdGuard Safari affinity planner is a separate public
boundary over the existing preprocessor AST. It uses a batch-local stack for
`safari_cb_affinity`, treats extra closes as no-ops, isolates ignored blocks,
and applies `safari_advanced` only to the current call's host setting. Plans
clone retained source rules in source order with typed slot and lane facts.
They do not mutate/filter-list conversion, generate Safari JSON, install DNR
rules, or claim browser execution.

wBlock's uBlock-style scriptlet vocabulary is an exact 150-spelling consumer
catalog rather than a union of AGTree, uBO, AdGuard, and ABP data. The validator
uses that catalog before parameter validation, rejects unsupported
`set-attr` values, and does not admit ABP snippet injection. Source spellings
absent from the pinned parser remain unsupported.

AdGuard evidence is similarly stage-partitioned. The TypeScript package is
built from its locked workspace and exposes JavaScript matching separately from
the DNR converter; the converter uses `@adguard/re2-wasm` rather than a
simulated browser callback. A temporary Go module imports the pinned urlfilter
package without changing the external checkout, while a temporary Swift worker
links only the pinned `ContentBlockerConverter` target to avoid treating
macOS-only `FilterEngine` or WebKit behavior as headless evidence. Runtime
versions are part of the source manifest and static workflow contract. These
entries do not make CoreLib behavior observable.

ABP adds another two-stage boundary. The current monorepo owns JavaScript
parsing and MV2 matching, while the MV3 converter receives the exact
`abp2dnr` native RE2 result before producing DNR JSON. The native binding is a
headless Chromium-RE2 mirror, not an installed browser rule. Its
`memoryLimitExceeded` path is recorded as a native capacity outcome distinct
from syntax rejection. Chrome and Edge share it, and Opera is recorded as the
same Chromium distribution rather than a third engine. The nonexistent Firefox
MV3 product remains unavailable. The DNR stage additionally rejects every
non-ASCII byte in `urlFilter`, `regexFilter`, and domain conditions; the owned
ABP2DNR regex profile applies that boundary without narrowing ABP MV2
JavaScript behavior.

The ABP validator admits `:has-text(...)` and `:-abp-contains(...)` as procedural
text operators. Bare `:contains(...)` remains ordinary ABP selector text at the
engine boundary and is not admitted as a procedural operator by the target
compatibility contract.

Braced ABP style bodies are checked against the exact inline property-name and
value allowlist: URL/function values and undeclared property tokens fail closed.

ABP snippet monitoring commands beginning with `log-if-`, plus the `race`
wrapper, are admitted without a domain only when every call is monitoring-only.
They remain owned ABP snippets with unknown arbitrary arguments and are not
converted into AdGuard or uBO scriptlet metadata.

ABP's native `$addheader` spelling is an exact product-only network modifier.
Validation preserves its request/response phase, permits x-* or `set-cookie`
names with printable ASCII values, excludes the reviewed forbidden header set,
and rejects exception/allowing rules.

WBlock closes the pipeline with its original WBE CLI. A rule first has parser
acceptance, then a compiler outcome (`native_rules`, runtime rules, and typed
`dnr:*` drops), then one of two executable boundaries: serialized WBE runtime
lookup with `regex_automata`, or WebKit JSON simulation over the checked-in
model. The static catalog preserves this ordering without equating the generic
unknown WebKit profile with wBlock's admitted translator. It records alternation
expansion, digit/word/boundary lowering, counted-repeat limits, unsupported
lookarounds/backreferences, and shape-dependent negative-lookahead translation.
This preserves structural acceptance of `a{,}` while recording its later drop
or runtime no-match. Rust 1.100.1 and the Node.js 24.24.0 simulator runtime are
both admitted for this source; neither substitutes for an actual macOS
`WKContentRuleListStore` compile or application run.

The current admitted WebKit translation profile additionally models wBlock's
32-level group-depth cap, 4096-byte translated-filter limit, and cumulative
DFA-wide-step limit for dot, negated, and overlapping positive character-class
atoms. It also multiplies grouped alternatives through counted repetition
before applying the 16-alternative translation cap. Anchored non-overlapping
classes remain admissible.

Brave is admitted as a consumer pair rather than an isolated library claim.
The pinned Brave Core source proves its 0.14.0 vendor/runtime wiring and
`resources.json` loading, the exact vendored `c69c8156...` upstream checkout is
the executable Rust engine, and `adblock-resources` supplies the exact
MIME/redirect manifest admitted for compatibility queries. The pinned manifest
contains no
scriptlet-template entries, so compatibility does not inherit uBO, ABP, or
AdGuard scriptlet parameters or aliases. It admits the exact 68 JavaScript
resource names as injectable Brave identities and redirect lookups with unknown
argument contracts. Native request and resource observations are separate from
the `adblock-rust` Apple serializer. Brave Core's iOS bridge is source-reviewed
only, so a positive serializer observation is not browser, iOS, WebKit, or
consumer-path execution evidence. A newer adblock-rust release or a Firefox
fork cannot substitute for this Brave consumer pin.

Brave rejects generic scriptlet injections and generic procedural/action
filters, and a procedural selector list must contain one branch. wBlock also
rejects generic blocking procedural/action filters without a positive
hostname, while generic exceptions remain admitted. These are consumer
validation constraints; the owned AST and parser retain the source forms.

Brave's `:matches-path(...)` AST retention is not a Rust-regex execution claim:
the admitted source only preserves the operator argument. Its regex context
remains unsupported until a consumer runtime stage is pinned.

Firefox is a different consumer admitted from its pinned in-tree `etp_engine`
fork. Its temporary worker exercises that engine's preparsed network request
path at Rust 1.95.0; it does not execute the Content Classifier wrapper. The
`compile` stage forces its lazy regex
path with one synthetic request and inspects debug compilation state, while
ordinary `match` observations retain the product's direct first-use behavior.
The worker deliberately does not load Brave resources. Remote Settings list
delivery and full Gecko/browser execution are outside the headless oracle
boundary.

The final conformance workflow is split into a bounded pull-request smoke job
and a scheduled/manual full job. Static checks enumerate the exact runtime,
adapter, fixture, build, and artifact commands, so product additions cannot run
outside the admitted source map. Each runner can emit only a normalized
observation report, and the workflow uploads those reports on failure rather
than any checkout, build output, or raw diagnostic stream. Cross-engine
documents are claims about adapter-specific stages: a JavaScript acceptance,
RE2 compile result, WebKit-simulator result, and native product application are
not interchangeable.

The stdlib-only oracle boundary is a bounded JSONL line protocol. A fixture
supplies `schema`, `id`, `case`, `adapter`, `stage`, `context`, `input`,
`subjects`, `options`, and `expected`; requests add `v` and remove only fixture
metadata, while one response line carries `v`, `id`, and an `observation`.
`recognize`, `compile`, and `translate` report `accepted` plus an optional
rejection `reason`; exact Brave translation may additionally carry one
sanitized rule with complete action, URL-filter, load-type, and resource-type
fields. `match` reports Boolean results aligned to `subjects`. Unexpected
translated rules or fields are protocol errors. Unavailable root/executable
state is an execution error, not syntax evidence.
Unsupported is the narrower adapter observation that a recognized case cannot
be handled at a declared stage. Expected values remain adapter-specific and
the checked-in base corpus uses an original self-test adapter, so observations
are not generalized across products.

## Implemented core contracts

1. **AST and location model.** Define borrowed versus owned text, enum shapes,
   `NodeType`/`ValueKind`/list discriminants, raw-preservation policy, and
   half-open byte spans. Cover empty, invalid, intentionally raw, comment,
   cosmetic, network, and filter-list nodes.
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

1. Pin reference revisions, isolate optional checkouts, and establish
   source/license provenance.
2. Introduce the minimal AST, source spans, raw text policy, and syntax enums.
3. Implement borrowed lexical primitives: tokenization, rule boundaries, and
   shared search/split/quote helpers. **Implemented.**
4. Implement a scriptlet parser/AST/generator vertical slice. **Implemented.**
5. Implement comment rules over the shared AST and lexical helpers. **Implemented.**
6. Implement network and host rules. **Implemented.**
7. Add raw/default cosmetic rule coverage over the stable tokenizer.
   **Implemented.** Element, CSS-injection, raw JavaScript, and raw HTML
   filtering bodies now share the cosmetic pattern/separator parser, while
   scriptlet-shaped bodies retain the scriptlet parser. Element selectors
   remain semantic raw `Value<String>` text. HTML filtering retains that raw
   default and additionally supports an opt-in structured selector AST.
8. Add compatibility tables and validator queries. **Compatibility tables,
   static provenance/query APIs, read-only validation, and the conservative
   JSONPath analyzer are implemented.**
9. Add conversion APIs over the tested AST and generator. **Implemented as a
   synchronous, non-mutating AST converter.** Concrete AdGuard, uBlock
   Origin, and Adblock Plus platforms select compatibility variants.
   Conversion supports common/network modifier and redirect normalization,
   stable cosmetic bodies, scriptlet aliases and bounded special cases, ABP
   one-to-many expansion, direct structured HTML `:has-text()` /
   `:contains()` dialect bridging, transactional filter lists, and
   conservative JSONPath crossing. It does not implement arbitrary
   selector-language lowering or async I/O.
10. Add bounded Tokio stream processing and reference-backed conformance.
    **The bounded Tokio pipeline and optional exact-pin oracle tooling are
    implemented.**
11. Add property, corpus, differential, fuzz, benchmark, and downstream
    integration tests when their corresponding behavior exists. **The
    bounded local corpus audit and differential-update contracts are
    implemented; the other future verification surfaces remain unclaimed.**

Each phase must add public documentation and focused tests. A new dependency
requires the admission record described in `CONTRIBUTING.md`.

## Public responsibility status

| Responsibility | Status | Documented limit |
| --- | --- | --- |
| Owned AST and diagnostics | Supported | Rust-native owned values; no TypeScript wire-format promise |
| Tokenization and line scanning | Supported | UTF-8 and CRLF/LF/CR with byte spans |
| Rule parsing and generation | Supported subset | Comment, network/hosts, cosmetic, and AdGuard/uBlock/ABP scriptlet syntaxes currently represented by the tests |
| Compatibility queries | Supported | Pinned AGTree MIT metadata plus independently authored exact resource-name facts with platform and alias queries |
| Validation | Supported subset | Concrete target, trust, modifier/scriptlet contracts, and conservative JSONPath diagnostics |
| Conversion | Supported subset | Proven network/cosmetic/scriptlet transforms; hosts, raw JS, ABP raw JSONPath, mutations, and arbitrary special-selector lowering return typed errors |
| Async filter-list processing | Supported | Bounded Tokio chunks, ordered output, explicit cooperative cancellation, and bounded retained diagnostics |
| Host extended-CSS runtime | Supported contract | Dependency-free typed evaluation and action plans through caller capabilities; no embedded selector/browser engine |
| Local corpus audit | Optional tooling | Explicit clean roots, bounded aggregate reports, and read-only drift inspection; not engine or browser evidence |
| Reference conformance | Intentional tooling-only boundary | Public checkout validation exists; reference execution is not part of normal builds/tests |
| Full AGTree parity | Not claimed | Behavior grows only with a focused original Rust fixture and documented deviation |

## Current non-goals

The AST, diagnostic, tokenizer, line-scanner, lexical-helper, comment, cosmetic,
scriptlet, network, and hosts parse/generate slices are implemented. The
compatibility validator consumes those AST values without reparsing or
mutation, aggregates ordered errors and warnings, enforces concrete-platform
modifier and scriptlet contracts plus separate trust permissions, and
classifies a proven subset of AdGuard, uBlock Origin, and Adblock Plus
JSONPath-like arguments. It is a syntax/diagnostic analyzer, not an evaluator;
unsupported constructs remain explicit warnings and no full AGTree parity is
claimed. Conversion is implemented only for the proven subsets documented in
`src/converter/mod.rs`; all changed values are generated and validated before
return. Upstream AGTree behavior is not admitted by description alone; any gap
without a focused Rust test and documented evidence stays outside this
surface, including a generic `$reason` semantic/conversion contract. The
cosmetic slice structurally models CSS blocks but does not create CSS
declaration or element-selector ASTs. HTML filtering retains a raw selector by
default and creates compound/combinator/attribute/pseudo-class selector nodes
when `parse_html_filtering_bodies` is enabled. Comment preprocessor expressions
intentionally remain raw semantic values. AGLint configuration is a
dependency-free semantic object/array/string/number/boolean/null AST for common
JSON5 input; unsupported comments and uncommon string escapes are typed parser
errors. Network parsing supports canonical basic modifiers and dependency-free
hosts/IP/domain validation; compatibility-sensitive modifier interpretation
remains outside the parser. The converter handles ordinary HTML selector trees
and the proven direct uBO/AdGuard text pseudo-class spelling bridge, while
deliberately rejecting special attributes, length constraints, mixed spellings,
and unsupported/lossy selectors. AST callers opt into structured HTML bodies;
raw converter facades request that structure during the initial parse. The
crate still does not contain general selector conversion or unimplemented async
stages. The implemented pipeline itself covers bounded
CPU processing and streaming I/O, but does not provide runtime reference
conformance. Generated compatibility metadata is copied
under the admitted AGTree MIT license; the YAML files themselves and reference
checkout are not packaged. The crate does not promise wire compatibility with
TypeScript object serialization. New behaviors are introduced only with focused
strict/tolerant and round-trip tests.
