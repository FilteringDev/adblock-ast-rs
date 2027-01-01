# adblock-ast-rs

`adblock-ast-rs` provides a Rust toolkit for parsing, generating,
converting, and validating an admitted subset of adblock filter rules through
a shared abstract syntax tree. The Rust API follows the responsibilities of the
TypeScript AGTree package in
[`tsurlfilter/packages/agtree`](https://github.com/AdguardTeam/tsurlfilter/tree/master/packages/agtree).
The public entry points follow the AGTree v5 conceptual surface while using
idiomatic Rust ownership, typed results, and explicit dependency injection.
This is not complete AGTree parity or a TypeScript wire-format promise.

## Status

This repository has an implemented shared AST, typed diagnostics, tokenizer,
line scanner, comment parser/generator slice, scriptlet parser/generator slice,
and the cosmetic-rule slice. The parser and generator support simple, metadata,
preprocessor, AGLint configuration, hint, and agent comments, scriptlets,
element selectors, AdGuard/uBlock/Adblock Plus CSS bodies, raw JavaScript
bodies, raw/default or structured opt-in HTML selectors, basic network rules,
and hosts-file rules plus empty/tolerant-invalid entries. Static modifier,
redirect, and scriptlet compatibility tables are generated from the pinned
MIT-licensed AGTree data plus narrowly admitted, independently authored factual
annotations. The validator performs platform, lifecycle,
modifier, scriptlet-contract, trust, and conservative JSONPath checks without
mutating the AST. Crate-level regex descriptors define explicit static
profiles, while the validator-owned analyzer classifies context-specific
slash literals without compiling or executing them. Synchronous conversion
now transforms owned AST values for concrete AdGuard, uBlock Origin, Adblock
Plus, Brave, Firefox, or wBlock targets. The default
`tokio-pipeline` feature adds bounded asynchronous filter-list streaming.
General structured selector conversion is still intentionally limited. The
project is not currently published to crates.io. Development checkouts retain
`0.0.0-dev` and cannot be published; protected `X.Y.Z` and
`X.Y.Z-beta.N` tags stage a publishable version through the
[release process](CONTRIBUTING.md#cratesio-releases).

The conformance contract keeps five outcomes separate: Rust parse and
normalization, generated static compatibility, external headless-engine
observation, dependency-free host-runtime planning, and actual browser or
platform execution. The parser, generated compatibility data, optional oracle
tooling, and typed host plans cover the first four only; browser and platform
execution remain outside this crate. The final evidence and pin audit is in
[the architecture contract](docs/architecture.md#conformance-evidence-and-pin-audit).
The committed-HEAD closeout reviewed on 2027-01-01 reconciles all six stacked
layers in PR #132: the hardened 40-entry/seven-Gitlink cache inventory, the
18-case/56-check contract matrix, HTML and wBlock cosmetic fixes, exact
engine-resource contracts, typed host-owned runtime handoffs, and the Brave
0.14 Core/vendored-engine pair. Source-specific snapshot dates and unresolved
evidence remain in [the cached reference audit](docs/reference-audit.md).

The closeout keeps these conservative deferrals explicit:

| Topic | Current public boundary |
| --- | --- |
| `$reason` | Generic lexical retention and exact consumer spelling-stage evidence do not establish a generic semantic, compatibility, or conversion contract |
| uBOL engine child | The parent checkout and parent blobs are reviewed, but the exact nested child Gitlink checkout is unavailable; the crate does not claim uBOL engine execution |
| Browser/platform execution | Safari, Brave, WebKit, Chromium, Gecko, Firefox, and other installed browser/platform execution remain unavailable; serializer, simulator, headless, and host-plan observations remain distinct |
| wBlock post-pin drift | Cosmetic/compiler blob movement after the reviewed pin is deferred for focused review; the exact redirect catalog and independently fixed Rust behavior are not promoted by cache ancestry |
| Corpus evidence | Local corpus audits are parser/generator/validator aggregates only and are never normative compatibility or browser evidence |
| AGTree parity | Constructs without an admitted Rust fixture and reviewed evidence remain unsupported or unclaimed, even when a TypeScript symbol or current upstream description exists |

## Public API quick start

```rust
use adblock_ast::{FilterListPipeline, RuleGenerator, RuleParserPipeline};

let mut parser = RuleParserPipeline::default();
let rule = parser.parse("||example.org^$script")?;
assert_eq!(
    RuleGenerator::generate(&rule)?,
    "||example.org^$script"
);

let list = FilterListPipeline::default()
    .parse("! Example\n||example.org^\n##.ad")?;
assert_eq!(list.children.len(), 3);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`RuleParserPipeline` is the strict single-rule convenience parser.
`FilterListPipeline` mirrors AGTree v5's tolerant filter-list behavior by
retaining invalid lines as `InvalidRule` values unless strict mode is selected
explicitly. `ignore_cosmetic` and `ignore_network` retain classified rules as
`Rule::Raw` without building their semantic children.

The crate root deliberately re-exports the stable v5-style vocabulary and
entry-point types. Responsibility modules such as `parser`, `generator`,
`converter`, `validator`, `compatibility_tables`, and `walker` remain
importable for focused use. `parser::StructuralRuleParser` and
`parser::RuleClassifier` provide the lower-level composition surface without
exposing tokenizer buffer layouts.

The crate makes no operating-system assumptions in its source. Initial CI
covers Linux x86_64 and AArch64; support for other operating systems and Rust
targets may be added after behavior exists to test.

## Implemented AST contract

The AST is owned and thread-safe. `NodeType`, `RuleCategory`, `ValueKind`,
`ListNodeType`, `ListItemNodeType`, and `SyntaxFlags` expose stable semantic
discriminants. `FilterList::children` is the uniform traversal root, and
`AstNode` provides typed node, source-span, raw-text, and child access.
Recognized rules skipped with `ignore_cosmetic` or `ignore_network` use
`RawRule`; tolerant syntax failures remain distinct `InvalidRule` values.
Comment, scriptlet, and selector values retain decoded semantic text, optional
raw spelling, and UTF-8 byte spans as applicable; absent scriptlet parameters
remain distinct from quoted empty strings.

`ParseOptions` and `ParserCapacity` define strict/tolerant, raw, location,
syntax, ignore, reset, and bounded-capacity controls. Public errors provide
span-aware parse, generation, conversion, validation, platform, and capacity
diagnostics.

## Compatibility metadata

`adblock_ast::compatibility_tables` exposes generated exact-name modifier,
redirect, and scriptlet tables through `has`, `get`, `supports`, `query`, and
`query_all`. `Platform` replaces direct bit-mask use in the public model, while
an explicitly injected `PlatformRegistry` resolves built-in and custom
platforms/groups. Each `SpecificPlatform` also exposes a `PlatformDescriptor`
for product, availability, accepted/output syntax, and its legacy generated
table base. The public 18-bit `PlatformMask` remains an exact bridge for the
original AGTree platform data and is not expanded for runtime-only targets.

The first-class catalog includes available AdGuard, uBlock Origin Lite/Origin,
Adblock Plus Manifest V3, wBlock content-blocker/Safari, Brave desktop/mobile,
and Firefox desktop/Android targets. `SpecificPlatform::KNOWN_ALL` additionally contains the
known but unavailable `adg_ext_firefox_mv3` and `abp_ext_firefox_mv3` identities.
`AllAvailableBuiltins` and `AllKnownBuiltins` expose the two catalog scopes.
The available concrete catalog contains 46 targets. The original 18 are
`adg_os_windows`, `adg_os_mac`, `adg_os_android`, `adg_ext_chrome`,
`adg_ext_opera`, `adg_ext_edge`, `adg_ext_firefox`, `adg_cb_android`,
`adg_cb_ios`, `adg_cb_safari`, `ubo_ext_chrome`, `ubo_ext_opera`,
`ubo_ext_edge`, `ubo_ext_firefox`, `abp_ext_chrome`, `abp_ext_opera`,
`abp_ext_edge`, and `abp_ext_firefox`. Newer identities are
`adg_ext_chrome_mv3`, `adg_ext_opera_mv3`, `adg_ext_edge_mv3`,
`ubo_ext_chrome_mv3`, `ubo_ext_opera_mv3`, `ubo_ext_edge_mv3`,
`ubo_ext_firefox_mv3`, `ubo_ext_safari_mv3`, `abp_ext_chrome_mv3`,
`abp_ext_opera_mv3`, `abp_ext_edge_mv3`, `wblock_cb_macos`,
`wblock_cb_ios`, `wblock_cb_ipados`, `wblock_cb_visionos`,
`wblock_ext_safari_macos`, `wblock_ext_safari_ios`,
`wblock_ext_safari_ipados`, `wblock_ext_safari_visionos`, `brave_os_linux`,
`brave_os_windows`, `brave_os_macos`, `brave_os_android`, `brave_os_ios`,
`firefox_os_linux`, `firefox_os_windows`, `firefox_os_macos`, and
`firefox_os_android`.

Public catalog groups are `adg_ext_chromium_mv3`, `adg_ext_mv3`,
`ubo_ext_chromium_mv3`, `ubo_ext_mv3`, `abp_ext_chromium_mv3`,
`abp_ext_mv3`, `abp_ext_current`, `wblock_cb_any`,
`wblock_ext_safari_any`, `wblock_any`, `brave_desktop_any`,
`brave_mobile_any`, `brave_any`, `firefox_desktop_any`, `firefox_any`, `mv3_any`,
`all_available_builtins`, and `all_known_builtins`. They never include an
unavailable member unless the group is specifically the all-known catalog.

The reviewed committed `uBlock` source records are represented by exactly 100
scriptlets and 51 redirects for uBlock Origin, and the same owned 100/51
resource surface is carried into uBlock Origin Lite. That is static catalog
identity, validation, and conversion evidence: neither count claims execution,
and the unavailable exact uBOL child Gitlink remains a separate engine boundary.

wBlock has the distinct `AdblockProduct::WBlock` identity while accepting
Common, AdGuard, uBlock Origin, and Adblock Plus source syntax and producing
uBlock Origin output syntax. A legacy base is only a generated compatibility
lookup bridge; it does not make two platform identities the same engine.
Native content-blocker targets stop at WebKit output and reject scriptlet/raw
JavaScript rule families and every extended-CSS construct. Safari-extension
targets retain the separately implemented runtime path that can consume
scriptlets and procedural cosmetics. This delivery-lane split is reflected in
rule-family, exact modifier-stage, and ordered regex-stage queries. Exact
consumer modifier support is the conjunction of `Source` and one delivery
stage: `Mv2` for uBlock Origin MV2, Brave, and Firefox; `Dnr` for uBOL; and
`WebKit` for wBlock. WBlock Safari extensions use `SafariDnr` only for the
admitted `redirect`, `removeparam`, and `uritransform` action paths. Redirects
use wBlock's exact 112-name resource catalog, and `uritransform` additionally
requires a trusted list. These stage families are static evidence, not browser
execution.

Brave has the distinct `AdblockProduct::Brave` identity, accepts Common,
uBlock Origin, and Adblock Plus syntax, and produces uBlock Origin output.
Its Linux/Windows/macOS/Android descriptors use the pinned paired
engine/resource evidence; iOS additionally has an independently observed
content-blocking translation boundary. These are static target facts, not
claims that this crate executes Brave. Redirect support is limited to names
independently recorded from the pinned Brave `adblock-resources` manifest;
unrelated uBO or Adblock Plus resources are unsupported, and names outside
that evidence remain unknown. The pinned manifest has no scriptlet templates,
so Brave does not inherit another product's scriptlet semantics. It admits the
68 exact JavaScript resource identities as both redirect and `+js(...)`
injection lookups, plus Brave's runtime `.js` completion, with variadic
arguments except for a single object-syntax argument and no trust requirement. Brave
HTML filtering is unsupported. Brave procedural `remove-attr`/`remove-class`
actions reject arguments beginning directly with a quote or slash, and `style`
rejects `image-set()`,
`url()`, backslashes, and block comments. Names outside the exact pinned
catalog remain unknown, and the admitted scriptlet records do not claim an
individual argument contract.
Firefox has the distinct `AdblockProduct::Firefox` identity for the in-tree
ETP fork. It accepts Common, uBlock Origin, and Adblock Plus network syntax and
emits uBlock Origin output, but it does not inherit Brave resources or claim
cosmetic, redirect, scriptlet, or hosts-list support. The adapter exercises the
pinned ETP engine directly; callers that need the Content Classifier wrapper
or hosts parsing remain a separate integration choice.

```rust
use std::sync::Arc;
use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::{
    FeatureSupport, Platform, PlatformDefinition, PlatformRegistry, SyntaxFeature,
};

let registry = Arc::new(
    PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new(
                "managed_chrome",
                SpecificPlatform::AdgExtChrome,
            )
            .with_override(
                SyntaxFeature::network_modifier("popup"),
                FeatureSupport::Unsupported,
            ),
        )
        .build()?,
);
assert_eq!(
    registry.concrete_support(
        Platform::custom("managed_chrome"),
        SyntaxFeature::network_modifier("popup"),
    )?,
    FeatureSupport::Unsupported,
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Registry construction validates names, inheritance cycles, group cycles,
duplicates, conflicting feature overrides, and conflicting regex-context
overrides. `PlatformDefinition::with_regex_override` and the corresponding
group API assign an ordered `RegexContextBehavior` explicitly; group behavior
takes precedence over a member's custom override, while unavailable targets
cannot be reactivated. `PlatformRegistry::concrete_regex_behavior` and
`query_regex_behavior` resolve those behaviors per concrete target. Support is
categorized independently for rule families, network modifiers, cosmetic
modifiers, scriptlets, redirects, selector/JSONPath dialects, and trust-gated
syntax. Unknown support is a typed query error and never falls through as
supported. Generated rows retain source provenance; normal runtime use does
not read reference files or the network.

## Validation

```rust
use adblock_ast::{
    RuleParserPipeline, RuleValidator, ValidationOptions,
};
use adblock_ast::compatibility_tables::SpecificPlatform;

let rule = RuleParserPipeline::default()
    .parse("||example.org^$domain=example.org")?;
let result = RuleValidator::validate(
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

`adblock_ast::regex` owns dependency-free regex context and profile
descriptors. `adblock_ast::validator::regex` provides a classifier for
independently supplied regex-bearing values and re-exports those descriptors:

```rust
use adblock_ast::regex::{RegexContext, RegexProfile};
use adblock_ast::validator::regex::analyze_regex;

let analysis = analyze_regex(
    "header:/text\\s+plain/gi",
    RegexContext::HeaderValue,
    &RegexProfile::ecmascript_legacy(),
);
assert!(analysis.is_present());
assert!(analysis.is_supported());
assert_eq!(
    analysis.pattern_span().unwrap().slice("header:/text\\s+plain/gi"),
    Some(r"text\s+plain"),
);
```

The extraction is deliberately context-specific: ordinary paths, URLs, and
scriptlet/procedural text are not searched generically for slash pairs.
`RuleValidator` resolves an ordered platform-specific pipeline for every known
regex-bearing context: network patterns, domain items, header/HLS/removeparam/
replace/url-transform values, `:matches-path(...)`, audited procedural selector
pseudos, JSONPath regexes and needles, and metadata-annotated scriptlet
arguments. Structural defects are `InvalidValue`; known target rejection is
`UnsupportedPlatform`; unknown or opaque capability evidence is the
non-fatal `UnverifiedRegex` warning. The selected built-in pipeline can include
separate source JavaScript, Chromium-RE2 compatibility, WebKit, Rust,
JavaScript runtime, or CoreLibrary stages. The static descriptors are not
engines or substitutes for executing a pattern.

wBlock uses a consumer-specific translation profile rather than the generic
unknown WebKit profile. It admits the pinned wBlock source lowering facts for
alternation, digit/word and edge-boundary escapes, bounded counted repetition,
and the translated escape subset; unsupported lookarounds/backreferences and
translation limits are rejected, while the shape-dependent negative-lookahead
rewrite remains `UnverifiedRegex`. wBlock content-blocker targets validate
source recognition then WebKit lowering. Safari-extension targets retain that
ordering and add the distinct native Rust runtime stage. Brave and Firefox
retain their independently owned pinned consumer Rust profiles.

ABP Manifest V3 network regexes use a separate ABP2DNR profile for the
native Chromium-RE2 syntax and a `CapacityUnverified` stage-availability
outcome. Passing static syntax checks therefore produces an
`UnverifiedRegexCapacity` warning: it does not claim that the native memory
limit, rule installation, or browser application boundary was exercised.

AdGuard/uBOL and ABP MV3 contexts deliberately reject regex-bearing
`removeparam`. wBlock Safari extensions are a separate, non-MV3 source/Rust/
opaque pipeline with WBE runtime and DNR-drop observations; that evidence is
not an MV3 exception or browser-application claim. `$reason` remains
deferred: some exact consumer datasets admit its spelling at selected stages,
and the parser can retain it generically, but the crate does not claim a
generic value semantic, cross-product compatibility, validation, or
conversion contract.

## Optional regex oracle protocol

Regex implementation investigations are isolated from the crate in
`tools/regex-oracle-sources.toml`. That separate manifest pins GPL-3.0 and
MPL-2.0 behavior references for uBO/uBOL, AdGuard, Brave's paired engine and
resource bundle, Firefox's ETP fork, ABP/ABP2DNR, Safari conversion, and wBlock. The admissions are
behavior-only: they do not admit CoreLibrary or compatibility-data copying. Set the corresponding explicitly named
`ADBLOCK_AST_*_ROOT` variables documented in
[CONTRIBUTING.md](CONTRIBUTING.md#external-behavior-references), then use
`bash tools/run-with-regex-oracles.sh` to verify exact clean checkouts before a
local debug command. Verification never downloads; normal Cargo builds and
tests need neither roots nor a network connection.

`tools/regex_oracle.py` is a stdlib-only JSONL driver. Each fixture contains:

- `schema`, a unique `[a-z0-9._-]+` `id`, a human `case`, and `adapter`;
- `stage` (`recognize`, `compile`, `translate`, or `match`), `context`, and
  regex-bearing `input`;
- `subjects` and `options`, plus the adapter-specific expected `observation`.

Only `match` permits a non-empty `subjects` array and expects Boolean
`matches`. Other stages expect `{"accepted":true}` or
`{"accepted":false,"reason":"..."}`. An exact Brave translation may add one
sanitized `rules` entry with complete `action`, `url_filter`, `load_type`, and
`resource_type` fields; unexpected rules or fields are rejected. A missing root
or adapter executable is an **unavailable** test, while an accepted/rejected
protocol response is an engine observation; `accepted: false` means that stage
is **unsupported** for that adapter and case. These observations are never
presented as universal engine results. The checked-in fixture corpus exercises
protocol behavior with `fixture-self`, not a product implementation.

The separate uBO corpus exercises original adapters against the pinned
checkouts only. `ubo` covers MV2 parsing, compilation, request/domain/header
matching, trusted response replacement, and the stock DNR converter. `ubol`
covers the uBOL parser plus custom and stock conversion. Neither adapter claims
a browser result: authoritative DNR `isRegexSupported()` and installed-rule
matching stay explicitly unavailable until their browser harness is run. The
workflow pins Node.js 26.14.0 alongside the exact source and submodule commits.

AdGuard observations are intentionally split across four facts: tsurlfilter's
JavaScript engine, the DNR converter plus its pinned re2-wasm validator, Go
`urlfilter`, and SafariConverterLib output. The checked-in drivers
use the exact source APIs from external roots and pin Node.js 26.14.0, Go
1.26.5, and Swift 6.4.3. RE2-wasm is not browser evidence, Go and Safari are not
CoreLib equivalence, and Safari conversion does not assert WebKit compilation
or request matching. No Safari host-browser version is inferred.

The ABP corpus separates Eyeo's JavaScript parser/MV2 matcher from the current
MV3 converter and abp2dnr's native Chromium-RE2 validation. Node.js 24.24.0 is
pinned for the native binding. Chrome, Edge, and Opera MV3 share this conversion
boundary. `memoryLimitExceeded` is a capacity outcome separate from a RE2
syntax error; no synthetic Opera engine or Firefox MV3 product is created, and
native `isRegexSupported` does not by itself prove browser rule installation
or application.

The wBlock corpus keeps WBE parser acceptance, Safari lowering/drop reasons,
`regex_automata` runtime lookup, and the checked-in WebKit simulator separate.
Rust 1.100.1 builds the pinned WBE CLI, and Node.js 24.24.0 runs the simulator.
The profile retains the translator's alternation, digit/word/boundary, counted
repeat, and escape admissions plus its 16-alternative/32-repeat/12-any-repeat
bounds. It deliberately distinguishes structurally accepted `a{,}` and
shape-dependent negative lookahead from later WebKit/runtime rejection.
Simulator acceptance is not an actual macOS WebKit compilation claim.

The Brave corpus requires the exact consumer pair: Brave Core
`ee3f4559181dc725b552a1b95bb40cbac80e1eb7`, its vendored adblock-rust 0.14.0
commit `c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9`, and the 68-name
`adblock-resources` bundle
`f86113be156df2728634820d8b53fbda6d7da84f` as one composite source.
The adapter observes native parser/match behavior and resource-backed redirects
and scriptlets, then records the paired `adblock-rust` Apple serializer
separately; Brave Core's iOS bridge remains source-reviewed only and Brave
browser execution is unavailable. It does not
promote a descendant upstream checkout or a Firefox fork into Brave behavior
when the committed consumer vendors another exact object.

The Firefox corpus builds the in-tree `etp_engine` fork with Rust 1.95.0 and
uses the same preparsed request boundary as its Content Classifier wrapper. It
does not load Brave `adblock-resources`; an absent redirect or scriptlet
payload is therefore an explicit consumer result, not evidence from the
upstream crate's retained modules. No Gecko/Firefox browser installation is
claimed by this headless adapter.

## Optional local corpus audit

`tools/corpus_audit.py` is a bounded, root-free-by-default local workflow over
explicit clean filter-list checkouts. Its worker uses the public parse,
generate, and validate entry points and emits aggregate diagnostics only.
`tools/corpus-sources.toml` intentionally does not pin the moving corpora; an
optional local manifest can inspect read-only pin-to-HEAD drift. Missing roots
are unavailable, not passing results, and no corpus report is evidence of
engine matching, rule installation, browser execution, or product resource
support. The worker is excluded from the Cargo package and normal build/test
graph. See [CONTRIBUTING.md](CONTRIBUTING.md#optional-local-corpus-audit).

## Optional extended-CSS oracle protocol

Extended selector investigations use a separate behavior-only source contract
in `tools/extended-css-oracle-sources.toml`. It pins AdGuard ExtendedCss,
uBO/uBOL, ABP/Brave, wBlock, and Safari-bound observations by exact commit and
selected parser/model/license blobs.

`tools/extended_css_oracle.py` accepts bounded JSONL fixtures with `schema`,
unique `id`/`case`/`adapter`, a stage (`recognize`, `parse`, `normalize`, or
`analyze`), `context`, `input`, `options`, and adapter-specific `expected`.
Accepted responses may include canonical text, operator/action names, and
issue codes. Rejected responses require a bounded reason. `unsupported`,
`unavailable`, and valid observation results remain distinct: a missing
checkout/adapter is tooling unavailability, not an engine outcome.

`tools/run-with-extended-css-oracles.sh` verifies explicitly named roots before
running an optional local debug command. The scheduled/manual workflow uses
credential-free pinned `actions/checkout`, moves every checkout to
`RUNNER_TEMP`, and exposes only root paths through environment variables. No
source checkout or third-party stderr is uploaded or required by normal Cargo
commands.

The AdGuard product adapter loads only the pinned ExtendedCss selector/CSS-rule
parser modules through the admitted TypeScript source root. It observes
recognition, AST operator/action extraction, canonicalization, and invalid
action/style analysis without applying selectors to a page or invoking
scriptlets.

The uBO layer observes the pinned MV2 `AstFilterParser` and the uBOL parser
with `nativeCssHas: true`. Its analysis stage separately inspects the exact
runtime operator maps: uBO exposes `content()`, while uBOL records that
operator as runtime-unavailable even though both compilers can produce a
procedural model. The uBOL Gitlink is verified at the exact child commit before
its adapter runs.

ABP and Brave evidence is intentionally split. ABP first observes filter
admission and separately invokes the `ElemHideEmulation` runtime parser, so an
accepted `#?#` rule can still become a runtime-invalid selector. Brave uses an
isolated temporary Rust helper linked to the exact `adblock-rust` 0.14.0 path
after verifying the same cosmetic blob and package version in the admitted
Brave Core vendor tree. It reports typed cosmetic operator/action observations,
not canonical selector text. Brave Core's separate Apple content-blocking
conversion is retained as a translation boundary; it does not erase the
native cosmetic-resource path or prove WebKit/browser/iOS execution. Generic
procedural rules, ABP aliases, inline actions, and unsupported uBO operators
remain adapter-specific observations rather than a common success bit.

wBlock observes its public parsed `CosmeticBody` and reports native,
procedural/runtime, and stylesheet/runtime-style boundaries without inferring
WebKit compilation. SafariConverterLib separately reports native content-
blocker conversion versus advanced-rule text; extended CSS is recorded as
`advanced-runtime-required`, not as Safari DOM evidence.

## Extended CSS conformance matrix

Product reports are aggregated with `tools/extended_css_matrix.py`. The
machine-readable summary groups one adapter and stage into
`observed`, `unsupported`, and `unavailable` counts. It never folds mixed
products into a common Boolean: for example, uBOL `content()` runtime absence
and Safari advanced-rule requirements remain distinct from parser rejection.

```sh
python3 tools/extended_css_matrix.py \
  --report "$RUNNER_TEMP/extended-css-oracle-adguard.jsonl" \
  --report "$RUNNER_TEMP/extended-css-oracle-ubo.jsonl" \
  --report "$RUNNER_TEMP/extended-css-oracle-abp-brave.jsonl" \
  --report "$RUNNER_TEMP/extended-css-oracle-wblock-safari.jsonl" \
  --output "$RUNNER_TEMP/extended-css-matrix-full.json"
```

| Matrix mode | Trigger | Scope |
| --- | --- | --- |
| Smoke | Pull-request oracle paths | Contract/static isolation, Python tests, fixture fake, and fake-only matrix |
| Full | Manual or scheduled | Exact source checkouts, AdGuard/uBO/uBOL/ABP/Brave/wBlock/Safari reports, and normalized matrix |

## Regex conformance matrix

The optional oracle workflow has two modes:

| Mode | Trigger | Scope |
| --- | --- | --- |
| Smoke | Pull request paths under `tools/` or oracle documentation/workflow files | Manifest/workflow/package hygiene, Python tests, and the original protocol fake |
| Full | Manual or weekly schedule | All pinned source checkouts and uBO, AdGuard, Safari, Brave, Firefox, ABP, and wBlock suites |

Full failure artifacts are normalized JSONL observations only: case ID,
adapter, stage, expected/actual observation, and status. Source checkouts,
third-party code, raw stderr, and Cargo package data are never uploaded. The
matrix deliberately keeps JavaScript, Go, Rust `regex_automata`, RE2/DNR,
WebKit simulation, and native macOS WebKit/application evidence distinct.
Missing browser or platform execution remains unavailable, not a passing
inference from another engine.

```sh
python3 tools/reference_check.py check-oracle-sources
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles.jsonl \
  --adapter fixture-self=tools/tests/fakes/regex_oracle_adapter.py
```

## Conversion

```rust
use adblock_ast::{
    RuleConverter, RuleGenerator, RuleParserPipeline,
};

let rule = RuleParserPipeline::default().parse(
    "example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')",
)?;
let converted = RuleConverter::convert_to_ubo(&rule)?;
assert_eq!(
    RuleGenerator::generate(&converted.result[0])?,
    "example.org##+js(set-constant.js, ads, [])"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`RuleConverter` and `FilterListConverter` expose transactional, deterministic,
read-only AST operations. `RawRuleConverter` and `RawFilterListConverter`
compose parse/convert/generate for text callers. `ConversionResult` always
contains output plus an explicit `converted` flag. Compatible one-to-many
results (notably Adblock Plus multi-call snippets) expand in source order.
Unchanged values are exact owned clones; changed rule-level raw text and source
spans are cleared while retained line endings remain intact. Conversion selects
its dialect from the descriptor `output_syntax`, so wBlock conversion uses
uBlock Origin semantics without losing its distinct product identity.
Unavailable targets fail validation/conversion even if the rule could otherwise
be copied unchanged. Use `ConversionOptions::for_platform` to pass an explicit
custom registry.
Conversion applies the same target validation to unchanged exact clones and to
changed generated outputs. Syntax-unverified regex warnings and target-specific
regex rejection become `ConversionErrorKind::UnsupportedRegex`; malformed
known regex input remains `InvalidRule`. A separate
`UnverifiedRegexCapacity` warning records an external native-capacity boundary
without turning static syntax acceptance into browser acceptance.
Structured HTML filtering bodies support the proven direct bridges from uBO
`:has-text(...)`/`:contains(...)` to AdGuard `:contains(...)`, and from AdGuard
`:contains(...)` to uBO `:has-text(...)`; AdGuard `:has-text(...)` is also
normalized to native `:contains(...)` for an AdGuard target. Raw converter
facades opt into the needed HTML structure automatically; AST callers must parse with
`parse_html_filtering_bodies`. Arguments are retained verbatim, while
AdGuard-to-uBO arguments rejected by uBO's quote rules remain conversion
errors. Special attributes, `:min-text-length(...)`, ABP aliases, mixed-dialect
spellings, and other lossy special selectors fail closed.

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
resources, element/CSS rules, ordinary structured HTML selectors, the direct
uBO/AdGuard HTML text-selector bridge above, scriptlet prefix/alias
normalization, the domain-modifier bridge, and the documented set-constant,
prevent-fetch, remove selector, and prune-response transforms. Hosts rules,
raw JavaScript cross-syntax conversion, arbitrary special selector rewriting,
unsupported platform modifiers/resources, ABP raw JSONPath crossing, mutation
JSONPath, and untrusted `v2:`/AdGuard JSONPath mode crossing return typed
errors rather than lossy output.

## Implemented lexical contracts

`adblock_ast::tokenizer` provides borrowed UTF-8 token and filter-list line
iterators with half-open byte spans. Cosmetic separators retain their AGTree
raw-content behavior, while line scanning recognizes CRLF, LF, and CR.
`adblock_ast::utils` provides parity-aware escape, quote/regex-aware search and
split, quote, and rule-whitespace helpers. These primitives do not constitute
parser or generator behavior.

## Scriptlet parsing and generation

```rust
use adblock_ast::{RuleGenerator, RuleParserPipeline};

let rule = RuleParserPipeline::default().parse(
    "example.org#%#//scriptlet('set-constant', 'ads', 'false')",
)?;
let text = RuleGenerator::generate(&rule)?;
assert_eq!(text, "example.org#%#//scriptlet('set-constant', 'ads', 'false')");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Both rule-level and filter-list entry points preserve strict/tolerant errors,
half-open UTF-8 byte spans, optional raw text, and CRLF/LF/CR boundaries.

## Cosmetic parsing and generation

```rust
use adblock_ast::{RuleGenerator, RuleParserPipeline};

let rule = RuleParserPipeline::default().parse(
    "example.org#$#@media screen {.ad { color: red }}",
)?;
assert_eq!(
    RuleGenerator::generate(&rule)?,
    "example.org#$#@media screen { .ad { color: red } }"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The rule parser recognizes all implemented cosmetic separators, including
common and extended element hiding, AdGuard/uBlock Origin/Adblock Plus CSS,
scriptlets, raw JavaScript, and raw HTML filtering. Comments are recognized
first and cosmetic syntax is recognized before network rules. The direct
single-rule pipeline reports typed strict errors; `FilterListPipeline` is
tolerant by default and retains invalid input.

The uBlock-family legacy `script:inject(...)` body is accepted for owned
input-normalization compatibility and generated canonically as `+js(...)`.
It is not evidence that the currently pinned uBlock Origin runtime admits the
legacy spelling.

Element selectors and JavaScript bodies remain semantic `Value<String>` text.
HTML filtering also retains its selector text by default, but setting
`ParseOptions::parse_html_filtering_bodies` creates a source-aware
`SelectorList` containing compounds, combinators, attributes, and pseudo-class
arguments. The structured tree is authoritative for generation when present;
otherwise the retained raw/default selector is used. AdGuard CSS keeps media,
selector, declarations, and removal state separately for compact generation,
while uBlock action pseudos are normalized without parsing a full selector AST.

Extended cosmetic values can also be constructed with the additive
`ExtendedCssRule` model. It retains source spans and raw spelling while
representing selector branches, native CSS segments, procedural operators,
arguments, and final actions as owned nodes. It is independent of existing
cosmetic struct layouts, so existing raw element/CSS rule behavior remains
source-compatible.

The structured values can be parsed through a separate additive entry point:

```rust
use adblock_ast::{
    ExtendedCssOperatorKind, ExtendedCssParser, ExtendedCssSelectorComponent,
};

let rule = ExtendedCssParser.parse(
    "example.org#?#.ad:has-text(/Sponsored/i):upward(2)",
)?;
let operator = match &rule.body.selector.children[0].components[1] {
    ExtendedCssSelectorComponent::Operator(operator) => operator,
    _ => unreachable!(),
};
assert_eq!(operator.kind, Some(ExtendedCssOperatorKind::Contains));
# Ok::<(), Box<dyn std::error::Error>>(())
```

`ExtendedCssParser` first recognizes the cosmetic envelope and then parses its
selector into native CSS segments and ordered procedural components. It keeps
unknown functional pseudos, regex/literal patterns, nested selectors, argument
spans, and exact spelling. Direct parsing is strict; independent capacity
limits bound source bytes, selector branches, semantic nodes, and nesting.
`ExtendedCssGenerator` serializes the same semantic values, including typed
nested selector/pattern/name/value arguments, final actions, uBlock
`matches-media`/`style`/`remove`, and AdGuard braced injection. Existing raw
lexemes are diagnostic/fidelity context, not an override for generated
semantics; impossible action placement and malformed values return typed
generation errors.

Extended-CSS compatibility is queried independently from selector parsing:
`SyntaxFeature::extended_css_operator(...)` and
`SyntaxFeature::extended_css_action(...)` resolve concrete or custom platform
support through `PlatformRegistry`. The catalog distinguishes aliases,
argument shape, final-action placement, host runtime needs, unsupported
targets, and explicitly removed syntax such as AdGuard `if-not`.
`ExtendedCssValidator` consumes the structured rule directly: it checks nested
selector depth, final-action placement, typed argument shape and arity,
operator aliases, upward ranges, source-dialect capability, concrete/custom
platform support, and procedural regex profiles without scanning the complete
source string again. Adblock Plus target validation additionally requires an
active dotted or `localhost` domain for blocking extended cosmetic and snippet
rules, while parser admission remains syntax-only; snippet exceptions and
`log-if-*`/`race` monitoring-only scripts retain their documented
domain-independent forms.
`ExtendedCssConverter` transforms the same owned value without reparsing:
aliases are normalized from the catalog, uBO `style`/braced declarations and
ABP action bodies are mapped only when all selector branches agree, modifiers
use the existing cosmetic bridges, and unsupported or lossy target operators
return typed `UnsupportedExtendedCss` errors. A selector with no procedural
operator or action retains ordinary `##`/`#@#` syntax, including for
content-blocker targets; structured extended-CSS entry never manufactures
`#?#` merely because the rule passed through the additive parser.

`ExtendedCssRuntime` evaluates the typed model through an
`ExtendedCssDomAdapter`. The crate does not embed a browser, selector engine,
regex engine, XPath engine, or mutation loop. Hosts advertise exact
capabilities and own stable node handles; the evaluator bounds candidates,
operations, actions, and nesting, then returns matched nodes plus explicit
mutation/style action plans without mutating the host.
`ExtendedCssRuntimeProfile` records product-only behavior such as AdGuard
all-branch `has()` semantics and uBOL's missing `content()` runtime. uBlock and
wBlock profiles can return `others()` and watch-attribute plans. Hosts that
opt into mutation implement `ExtendedCssActionAdapter`; action application is
explicit, bounded, and non-transactional.
`ExtendedCssRuntimeOptions::for_platform` resolves this concrete profile;
`content()` is supported by uBlock Origin targets and rejected by every
uBlock Origin Lite MV3 target during static validation and conversion.

## Host-owned runtime handoffs

Syntax that has a proven consumer runtime lane but no safe cross-filter
serialization is exposed as an owned typed handoff instead of fake uBlock or
AdGuard text:

```rust
use adblock_ast::{
    compatibility_tables::SpecificPlatform, converter::ConversionOptions,
    parser::{ParserOptions, parse_rule}, plan_wblock_raw_javascript,
};

let source = parse_rule(
    "example.org#%#globalThis.ads = false",
    &ParserOptions::default(),
)?;
let options = ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos)
    .with_filter_list_trusted(true);
let handoff = plan_wblock_raw_javascript(&source, &options)?;
assert_eq!(handoff.body(), "globalThis.ads = false");
assert_eq!(handoff.domains.children.len(), 1);
```

The wBlock handoff is available only for the four Safari-extension targets. It
retains the exact body, domains, exception state, and complete source AST.
Current wBlock evidence uses one `ListInput.trusted` provenance bit for raw
AdGuard JavaScript, so resource eligibility is not additionally required.
Trusted scriptlet resources retain their separate two-permission contract.
Native wBlock content blockers reject the handoff, and no rule text or
JavaScript execution is produced by this crate.

`plan_safari_filter_list` separately interprets the typed
`!#safari_cb_affinity(...)` and `!#safari_advanced(...)` comments already parsed
from an AdGuard list. Each retained `SafariFilterListRulePlan` carries its
source rule, source index, effective slot scope, and native/advanced lane in
source order. Affinity closes and state are local to each plan call. Callers
must explicitly establish that the input was preprocessed; the planner rejects
any retained unresolved `!#if`, `!#else`, `!#endif`, or `!#include` directive
before producing a result. It is bounded, leaves comments and ordinary
converter/list generation unchanged, and emits neither browser JSON nor an
executable payload.

## Comment parsing and generation

```rust
use adblock_ast::{RuleGenerator, RuleParserPipeline};

let rule = RuleParserPipeline::default().parse(
    "[AdGuard 4.0; uBlock Origin 1.55]",
)?;
assert_eq!(
    RuleGenerator::generate(&rule)?,
    "[AdGuard 4.0; uBlock Origin 1.55]"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Comments are recognized before scriptlet syntax. The direct
The direct comment parser is always strict; `FilterListPipeline` can retain
malformed comments as invalid rules in tolerant mode. Supported comment
generation is canonical and does not reuse stale raw parameter spelling.
AGLint configuration values are represented semantically for a dependency-free
JSON5-compatible subset (objects, arrays, strings, booleans, null, numbers, and
trailing commas). Generation emits compact JSON syntax without wrapper braces.
JSON5 comments and uncommon escape forms are currently reported as typed syntax
errors rather than interpreted.

## Differential-update metadata

`Diff-Path` is recognized as filter-list metadata and can be strictly analyzed
without a transport or patch dependency:

```rust
use adblock_ast::FilterListPipeline;
use adblock_ast::diff_updates::analyze_filter_list_at;

let list = FilterListPipeline::default().parse(
    "! Diff-Path: ../patches/list-m-28334180-60.patch#list1\n",
)?;
let analysis = analyze_filter_list_at(&list, 1_700_054_400)?;
assert!(analysis.is_expired());
# Ok::<(), Box<dyn std::error::Error>>(())
```

`DiffPath` retains the explicit or implicit `h|m|s` resolution, checked epoch
time and positive expiration, optional fragment resource selector, and any
retained raw/header/rule/part spans. Missing metadata is a typed analysis
state; invalid values and duplicate `Diff-Path` comments are errors. The
fragment-free relative reference is exposed independently from the resource
name.

The admitted path contract permits ordinary ASCII directories, root-relative
`/`, plus `./` and `../`, but rejects protocol-relative `//host` references,
schemes, backslashes, percent encoding, queries, Unicode, whitespace/control
bytes, and repeated fragments. Patch names use `[a-zA-Z0-9_.]{1,64}` and resource names
use `[a-zA-Z0-9-_]{1,64}`. The metadata path layer performs no URL joining,
download, digesting, or patch application.

`DiffReferencePolicy::AdGuard` is an explicit opt-in used by the processor and
also available through policy-aware `DiffPath`/filter-list analysis APIs. It
admits canonical absolute HTTP(S) patch URLs observed in the AdGuard consumer
path, requires an explicit patch filename path, and rejects repeated path
slashes. Default standalone parsing, `analyze_filter_list`, and
`DiffUpdateOptions` remain relative-only.

The processor adds dependency-free URL resolution for validated `Diff-Path`
references. It admits `http`/`https` source URLs without user info, query,
fragment, percent encoding, or backslash; canonicalizes host case, default
ports, and dot segments; and always resolves on the installed URL's host and
base directory unless the selected AdGuard profile admits an absolute patch
URL. The path's fragment remains an exact patch-block selector.
Identical fragment-free fetch URLs are downloaded once for all matching
selectors.

`DiffUpdateProcessor` is a synchronous state machine, not an HTTP client:

```rust
use adblock_ast::diff_updates::{
    DiffUpdateFetchResponse, DiffUpdateOptions, DiffUpdateProcessor,
    DiffUpdateResource, DiffUpdateStep,
};

let installed = DiffUpdateResource::named(
    "https://example.com/lists/main.txt",
    "main",
    b"! Diff-Path: next-s-1700000000-3600.patch#main\n",
);
let mut processor =
    DiffUpdateProcessor::start(vec![installed], DiffUpdateOptions::default());
let step = processor.poll(1_700_000_100, 1_700_100_000);
if let DiffUpdateStep::Fetch(plan) = step {
    // The caller performs this request synchronously or asynchronously.
    let response = DiffUpdateFetchResponse::not_found(plan.request_id());
    let next = processor.accept_response(response, 1_700_000_100, 1_700_100_000);
    assert!(matches!(next, DiffUpdateStep::Complete(_)));
}
```

Responses are caller-owned: 404, zero-length 200, and 204 schedule a retry no
earlier than 30 minutes later. Non-empty 200 bytes are strictly parsed and
applied as an exact atomic resource batch, every digest is checked against the
exact candidate bytes, and updated lists must parse and contain one valid
`Diff-Path`. A chain then emits another fetch plan or schedules at the next
path's checked expiry. Cycles, repeated canonical URLs, the default limit of
10 fetches per resource, invalid clocks, malformed data, and caller-reported
transport failures return a full-sync fallback at the caller's
`next_full_sync`, retaining the typed root error. Any failed or unavailable
chain returns the original complete resource snapshots, never partial patch
state. Every response carries the `request_id` from its fetch plan; stale or
foreign responses are rejected without consuming the active plan, so the
correct response can still be submitted.

Filter-list bytes supplied to and produced by this layer are the original
non-expanded text. The processor does not own preprocessor expansion,
conversion, validation, filesystem state, executor, or process.

RCS patch files can also be parsed and inspected without applying them:

```rust
use adblock_ast::diff_updates::parse_diff_patch;

let patch = parse_diff_patch(
    "diff checksum:0123456789012345678901234567890123456789 lines:2\n\
     a0 1\n||example.org^\n",
)?;
let analysis = patch.analysis();
assert_eq!(analysis.added_line_count(), 1);
assert!(analysis.is_validation_ready());
# Ok::<(), Box<dyn std::error::Error>>(())
```

`DiffPatchParser` supports bare unsigned RCS patches, optional `diff` fields,
and named batch blocks. It retains directive fields in wire order (including
unknown extension fields), exact payload line endings, final unterminated
payloads, byte spans, and optional raw records. A directive's `lines` value is
the LF count framing its body; add payload is consumed by the declared
operation count, so payload that starts with `a`, `d`, or `diff` is never
mistaken for patch control syntax. Bare CR is not record framing.

Strict mode rejects duplicate recognized `name`, `checksum`, `lines`, and
`sha256` fields. Tolerant mode retains invalid blocks/records, reports
diagnostics through an optional callback, and marks them inapplicable.
`checksum` is SHA-1 and `sha256` is SHA-256; typed expectations accept either
hexadecimal casing, but the candidate bytes are never normalized:

```rust
use adblock_ast::diff_updates::{parse_diff_patch, verify_diff_digests};

let directive = parse_diff_patch(
    "diff checksum:a9993e364706816aba3e25717850c26c9cd0d89d lines:0 \
sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD\n",
)?;
let verification = verify_diff_digests(
    directive.blocks()[0].directive().unwrap(),
    b"abc",
)?;
assert!(verification.is_match());
# Ok::<(), Box<dyn std::error::Error>>(())
```

Every advertised algorithm must match. A directive with no advertised digest
produces no comparisons and is not a match; `has_expectations` distinguishes
that representable state. `DiffDigest` also calculates individual exact-byte
values, encodes lowercase/uppercase hex, and constructs verified `checksum` or
`sha256` directive fields. `DiffPatchGenerator`
serializes constructed or parsed AST values and can preserve complete retained
raw text. `generate_bytes` is the exact-byte form for payloads that are not
UTF-8; the string form reports a typed generation error rather than replacing
bytes.

An RCS patch can also be generated directly from exact snapshots without
invoking a host command:

```rust
use adblock_ast::diff_updates::{
    DiffPatchApplier, DiffPatchDigestConfig, DiffPatchGenerateOptions,
    DiffPatchGenerator,
};

let options = DiffPatchGenerateOptions::default()
    .with_digests(DiffPatchDigestConfig::Sha1AndSha256)
    .with_max_internal_work(1_000_000);
let patch = DiffPatchGenerator::between_with_options(
    b"one\nold\n",
    b"one\nnew",
    None,
    &options,
)?;
assert_eq!(DiffPatchApplier::apply(b"one\nold\n", &patch)?.bytes(), b"one\nnew");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Snapshot generation uses a deterministic bounded line-oriented Hirschberg/LCS
edit script in original RCS coordinates. LF, CRLF, bare CR, unterminated
records, and non-UTF-8 bytes participate in exact equality. The generator
combines contiguous edits, emits `dN C` then `aN C`, computes `lines` from
actual body LF framing, and supports none, SHA-1, or dual SHA-1/SHA-256
digests; a SHA-256-only configuration is not representable. Equal snapshots
produce one controlled empty unsigned block by default, or an explicit
zero-line directive under `DiffPatchEqualPolicy::Directive`.

`DiffPatchGenerateOptions` bounds source/target bytes, logical lines, edit
count, internal work, and serialized output. A returned AST has already been
self-applied through the exact transactional applier, with advertised
digests and exact target equality checked before public return. No shell,
external `diff`, filesystem, or operating-system behavior is involved.

Parsed RCS edits are applied transactionally to caller-owned bytes:

```rust
use adblock_ast::diff_updates::{DiffPatchApplier, parse_diff_patch};

let patch = parse_diff_patch(
    "d2 1\na2 1\n||replacement.example^\n",
)?;
let applied = DiffPatchApplier::apply(
    b"||one.example^\n||old.example^\n||three.example^\n",
    &patch,
)?;
assert_eq!(
    applied.bytes(),
    b"||one.example^\n||replacement.example^\n||three.example^\n",
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Positions remain 1-based in the original source: `dN C` deletes `C` original
lines beginning at `N`, and `aN C` inserts its payload after original line
`N`. `N=0` is valid only for insertion at the start. Multiple commands use a
checked moving offset and must advance monotonically. Retained base bytes and
LF, CRLF, or CR endings remain exact, including final unterminated data and
non-UTF-8 bytes. Added records retain their parsed payload and line ending.

`DiffPatchApplier::apply` accepts a sole unnamed or unsigned block.
`apply_named` selects one exact `name`, while `apply_batch` applies every
installed named resource that matches a unique block. Duplicate patch or
installed names are errors; no-match is explicit; unmatched resources are
ignored; and no owned batch result is returned if any matched structure,
candidate digest, range, or bound fails. Any present `checksum` and/or
`sha256` is verified over the exact candidate output before `AppliedDiff` is
released. A bare or directed block with no digest remains an unsigned
transaction.

`DiffPatchApplyOptions` independently bounds base bytes, output bytes, edit
count, base/output lines, and batch resources. The apply layer performs no
filter parsing, URL joining, download, process, filesystem, or network I/O.

## Network and hosts parsing and generation

```rust
use adblock_ast::{RuleGenerator, RuleParserPipeline};

let rule = RuleParserPipeline::default().parse(
    "@@||example.org^$important,domain=example.org",
)?;
assert_eq!(
    RuleGenerator::generate(&rule)?,
    "@@||example.org^$important,domain=example.org"
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`parse_network_rule` and `parse_host_rule` are strict direct entry points.
Rule-level parsing recognizes comments and scriptlets first, then basic network
rules; setting `ParseOptions::parse_host_rules` additionally recognizes hosts
syntax before falling back to a basic network rule. Network generation emits
canonical comma-separated modifiers. Domain-only hosts rules carry an implicit
`0.0.0.0` address and therefore generate in full hosts-file form. The owned
hosts AST, parser, and generator preserve every alias after an IP address.
Target validation and conversion separately enforce the pinned Brave and wBlock
consumer boundary of one hostname after the IP; Firefox's hosts family remains
unsupported.

## AST traversal

`walker` provides borrow-safe depth-first traversal over the public AST without
requiring mutation or reparsing:

```rust
use adblock_ast::{NodeType, WalkAction, WalkOptions, RuleParserPipeline, walk};

let rule = RuleParserPipeline::default().parse(
    "||example.org^$script",
)?;
let mut options = WalkOptions::new(Vec::<NodeType>::new())
    .with_filter([NodeType::NetworkRule, NodeType::Modifier])
    .with_enter(|node, _parent, seen| {
        seen.push(node.node_type());
        WalkAction::Continue
    });
walk(&rule, &mut options);
assert_eq!(
    options.into_context(),
    [NodeType::NetworkRule, NodeType::Modifier],
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`WalkOptions` also supports reverse traversal, enter/leave callbacks,
caller-owned context, and `Skip`/`Stop`. `find`, `find_last`, and `find_all`
return borrowed `AstNode` views in deterministic document order.

## Requirements

- Rust 1.100.1, pinned in `rust-toolchain.toml`
- `rustfmt` and Clippy, installed as toolchain components

`Cargo.toml` declares the same minimum supported Rust version as the pinned
development toolchain. Use `rustup` from the repository root so Cargo selects
the checked-in toolchain.

## Verification

```sh
python3 tools/check_line_count.py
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
| `src/pipeline/` | Implemented bounded Tokio async stream processing behind `tokio-pipeline`. |
| `src/validator.rs` | Implemented read-only compatibility and conservative JSONPath validation. |
| `src/compatibility_tables/` | Implemented generated data-backed syntax and product support queries. |
| `src/walker.rs` | Implemented read-only AST walk and search API. |
| `src/tokenizer.rs`, `src/utils.rs` | Implemented borrowed tokenization, line scanning, and shared lexical helpers. |
| `tests/` | Public API and behavior regression tests. |
| `tools/` | Stdlib-only reference isolation and regex/extended-CSS oracle protocol tooling; excluded from Cargo packages. |
| `docs/architecture.md` | The TypeScript-to-Rust responsibility map and implementation order. |
| `.github/workflows/` | Required repository and moving-toolchain checks. |

## Development and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before making changes and
[AGENTS.md](AGENTS.md) for the agent-oriented repository guide. Security
reports must follow [SECURITY.md](SECURITY.md).

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
