# Cached reference audit

## Purpose

This is a sanitized snapshot of the optional cached-reference audit performed
for `2026-12-18`. It inventories all 33 Git worktrees in the supplied cache,
including nested build checkouts and Gitlinks, and compares each worktree with
the exact pins in the three admitted manifests:

- `tools/reference-sources.toml`
- `tools/regex-oracle-sources.toml`
- `tools/extended-css-oracle-sources.toml`

Run `python3 tools/reference_audit.py` to reproduce the inventory against another
explicit cache. The audit reports identities, revisions, ancestry, selected blob
identities, cleanliness, and submodule matches; it does not copy or emit source
text. A cached `HEAD` is not an admitted pin. A changed commit or blob is
freshness evidence only until the relevant adapter, fixture, provenance, and
product contract have been reviewed.

## Classification

| Cached repository | `HEAD` | Classification | Manifest comparison |
| --- | --- | --- | --- |
| AdGuard/AdguardFilters | `bf413b907297` | Moving filter corpus | Not pinned by design |
| AdGuard/DiffBuilder | `2c395889e516` | Differential-update generator/updater candidate | Not admitted |
| AdGuard/ExtendedCss | `60bfb87fd541` | Extended-CSS parser/runtime reference | Pin ancestor; selected manifest-level blob drift |
| AdGuard/FilterListManager | `7577b19d671c` | Filter-list and update consumer candidate | Not admitted |
| AdGuard/FiltersDownloader | `acffcb6f5171` | Downloader/preprocessor consumer candidate | Not admitted |
| AdGuard/KnowledgeBase | `f8718d375ed4` | Product-facing syntax documentation | Pin ancestor; selected documentation blob drift |
| AdGuard/NativeLibsCommon | `21626c330f33` | Unrelated native build infrastructure | Unmatched |
| AdGuard/RulesEditor | `613d18691fa1` | Editor tokenization, not an AST/runtime oracle | Unmatched |
| AdGuard/SafariConverterLib | `44a3ba4a78f8` | Safari conversion reference | Exact pin and selected blobs for regex and extended CSS |
| AdGuard/SafariConverterLib dependency: PunycodeSwift | `30a462bdb439` | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib dependency: swift-argument-parser | `41982a3656a` | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib dependency: swift-psl | `7ccee9d576d4` | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/Scriptlets | `5e4c27c51754` | Scriptlet behavior reference | Pin ancestor; selected admitted blobs exact |
| AdGuard/diffupdates | `54c95f2ba46c` | Differential-update protocol specification | Not admitted |
| AdGuard/tsurlfilter | `33cc81e945a6` | AGTree and AdGuard JS/DNR reference | Both pins ancestors; selected admitted blobs exact |
| AdGuard/urlfilter | `61be1fa2c0cd` | AdGuard Go network/regex reference | Pin ancestor; selected blobs exact |
| Brave/adblock-lists | `420ca0149a6e` | Moving filter corpus | Not pinned by design |
| Brave/adblock-resources | `65b02464a4e9` | Resource and generated metadata reference | Pin ancestor; selected resource blobs drift |
| Brave/adblock-rust | `9e7edab16bee` | Brave typed cosmetic and Rust network engine | Regex and extended-CSS pins are ancestors; the selected cosmetic blob remains exact and now shares the reviewed 0.13.6 consumer pair |
| Brave/brave-core | `6189ebc2de88` | Brave consumer wiring reference | Paired pin ancestor; vendored version, cosmetic blob, and iOS bridge are admitted together |
| easylist | `2358283d1d5c` | Moving ABP filter corpus | Not pinned by design |
| Eyeo/abp2dnr | `fc7f9306c505` | ABP DNR/RE2 reference | Exact pin and selected blobs |
| Eyeo/abp2dnr dependency: Abseil | `8028a87c96d` | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/abp2dnr dependency: RE2 | `1e44e72d31d` | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/extensions | `7b4b2f28c87e` | ABP parser, cosmetic, and DNR reference | Pins ancestors; changed manifest is observed, selected parser/runtime review remains separate |
| Mozilla/Firefox | `47997181c4ca` | Firefox ETP Rust consumer reference | Pin ancestor; selected blobs exact |
| OxiBelt/string2fingerprint | `1851a759f77f` | Unrelated text/anomaly-scoring project | Unmatched |
| uBlockOrigin/uAssets | `2383a1e18959` | Moving uBO filter corpus | Not pinned by design |
| uBlockOrigin/uBOL-home | `9b20b6a99057` | uBOL compiler/runtime reference | Pins ancestors; parent selected blobs exact; cache HEAD is dirty at the `uBlock` Gitlink |
| uBlockOrigin/uBOL-home/uBlock | `092e026a64b2` | Exact admitted uBOL child | Exact submodule pin after the paired parent/child refresh |
| uBlockOrigin/uBlock | `092e026a64b2` | uBO parser/runtime/scriptlet reference | Extended-CSS pin ancestor with selected blobs exact; reference/regex selected network and scriptlet blobs drift |
| uBlockOrigin/uBlock.wiki | `ddb461b39f3e` | Explanatory uBO documentation | Exact pin and selected blobs |
| 0xCUB3/wBlock | `f00169f643a6` | wBlock AST/compiler/runtime/WebKit reference | Both pins ancestors; parser/compiler/runtime selected blobs drift |

The 33 repositories produce these aggregate facts: 19 have one or more admitted
manifest matches, 14 are unmatched corpus/spec/dependency/unrelated worktrees,
one is dirty at a current Gitlink, and 13 have pin or selected-blob drift.
Neither “unmatched” nor “drifted” is itself a parser or compatibility failure.

## Confirmed consistency

- AdGuard AGTree-selected blobs, ExtendedCss selector/parser model blobs,
  urlfilter network/regex blobs, and SafariConverterLib selected blobs retain
  their admitted identities.
- uBO's selected procedural parser and MV2 runtime blobs remain exact for the
  extended-CSS pin. The crate's separate MV2 `content()` runtime and uBOL
  non-`content()` profile match that boundary.
- Brave Core's selected consumer/resource/iOS blobs remain exact. Brave
  Core's admitted 0.13.6 consumer pin is distinct from newer `adblock-rust`.
- ABP parser, cosmetic, DNR, RE2, and Abseil selected blobs and required
  submodule identities match their admitted contracts.
- Firefox's selected `etp_engine` and Content Classifier wrapper blobs remain
  exact despite unrelated top-level repository movement.
- The wBlock `webkit.rs` boundary remains exact, while parser/compiler/runtime
  blobs differ after the admitted pins.

These facts preserve the existing separation between parse/normalize, static
compatibility, optional engine observation, host planning, and browser/platform
execution. None establishes an actual browser installation or match.

## Review-required differences

| Area | Evidence | Current contract decision |
| --- | --- | --- |
| Cached-reference reproducibility | Existing optional tools verify supplied exact roots, but did not inventory an arbitrary cache or nested worktrees | Add the bounded `reference_audit.py` inventory and keep it outside normal Cargo/package behavior |
| Documentation inventory | Firefox and dated source drift were incomplete in the architecture summary | Correct the summary; record exact/fresh/current facts separately |
| uBO recursive runtime checks | Current adapters inspect every bounded nested compiled task | Keep recursive nested-`content()` fixtures; static and runtime validation separately distinguish uBO Origin from uBOL |
| Firefox stage truth | Regex compilation is lazy in the consumer | The adapter forces the exact lazy stage and the admitted ETP wrapper's standard-list format is reflected in target support |
| wBlock direct adapter | Direct execution must not bypass exact-root/toolchain checks | The adapter verifies its exact HEAD, clean root, toolchain, and direct lock before building |
| ABP capacity path | Native reason mapping and fixture expectations must survive the composite adapter | The adapter preserves native memory-capacity rejection separately from static syntax |
| Corpus selection | A global first-file strategy can omit later roots | Bounded per-root rotation covers later declared path roots without treating corpus evidence as engine evidence |
| Brave resources | Current metadata changed while the prior catalog was fixed to an older reviewed manifest | Pin the reviewed current resource bundle, regenerate exact redirect identities, and admit JavaScript resource injection separately |
| Brave scriptlet identities | Resource payloads can be injected through `+js(...)` | Exact 60-name injection identities were admitted with unknown argument contracts; no uBO/AGTree template semantics are inherited |
| Scriptlet values | Current AdGuard cookie/storage behavior has constraints not represented in generated value metadata | Add original role/value constraints and focused validation tests |
| `$reason` | Current product documentation describes support, while the crate only retains lexical spelling | Add product-specific evidence before semantic support or conversion |
| Differential updates | AdGuard protocol and consumers disagree on absolute references and directive framing | Add admitted consumer fixtures, then choose explicit generic or product-profile behavior |
| uBlock pin families | Long-pattern engine and exact scriptlet catalog additions were reviewed with focused evidence | Move uBO and the uBOL parent/child pair to the reviewed exact revision |
| wBlock pin families | AST/parser/compiler/runtime hardening changed while WebKit blob stayed exact | Refresh both pins at the shared reviewed HEAD with wide-repeat/group-depth fixtures and current cosmetic fixtures |
| ABP stage truth | Admission and runtime selector validation were initially observed in one call | `recognize` uses only `Filter.fromText`; later stages use the emulation parser, and target validation independently applies positive-domain admission |
| Brave consumer pairing | Extended-CSS evidence used a newer upstream engine than Brave Core vendored | Require exact Brave Core/adblock-rust 0.13.6 package and cosmetic-blob equality |
| wBlock delivery lanes | Extension runtime scriptlet/regex capability leaked into native WebKit content-blocker targets | Separate native WebKit output from extension-owned scriptlet/cosmetic/runtime stages |
| Firefox hosts format | Generic engine support was attributed to a wrapper using standard parse options | Firefox platform support rejects hosts-family input until explicit Hosts-format wiring exists |
| AdGuard ExtendedCss evidence | The adapter loaded CSS-rule/style dependencies absent from the selected-blob manifest | Admit exact selector query, CSS-rule, and style-block blobs and retain the historical AGTree v5-alpha baseline separately |
| Native content-blocker separators | Additive structured parsing could manufacture `#?#` for a plain selector | Preserve ordinary `##`/`#@#` unless a procedural operator/action is present |

## Non-actions

This audit does not:

- promote a newer commit to an admitted pin;
- copy a GPL or MPL implementation, payload, or generated catalog;
- generalize an adapter stage across engines;
- equate parser acceptance, static support, matching, conversion, or host
  planning with browser execution;
- treat a moving filter corpus as a normative support matrix; or
- admit `string2fingerprint`, editor tooling, native build infrastructure, or
  resolved Swift build dependencies as product references.
