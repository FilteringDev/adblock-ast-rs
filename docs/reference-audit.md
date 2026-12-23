# Cached reference audit

## Purpose

This is the sanitized closeout snapshot of the optional cached-reference audit
performed on `2026-12-22` after the ten preceding conformance implementation
layers. The audit date is distinct from the per-source manifest snapshot dates.
It inventories all 33 Git worktrees in the supplied cache, including nested
build checkouts and Gitlinks, and compares each exact `HEAD` with the admitted
manifests:

- `tools/reference-sources.toml`
- `tools/regex-oracle-sources.toml`
- `tools/extended-css-oracle-sources.toml`

Run `python3 tools/reference_audit.py` to reproduce the inventory against
another explicit cache. The audit reads commit, blob, ancestry, status, and
Gitlink objects; it does not use a modified working-tree file as evidence and
does not copy or emit source text. A cached `HEAD` is not an admitted pin.
Ancestry or selected-blob drift is freshness evidence only until the relevant
adapter, fixture, provenance, and product contract have been reviewed.

## Classification

`HEAD` values below are identifying prefixes of exact 40-character Git
objects. “Dirty” describes the cache state only; selected-blob comparisons
still come from the committed Git objects. “Unavailable” means the bounded
status inspection could not complete, not that the worktree is clean.

| Cached repository | `HEAD` | Cache state | Classification | Manifest comparison |
| --- | --- | --- | --- | --- |
| AdGuard/AdguardFilters | `696f02ab1c43` | Dirty | Moving filter corpus | Not pinned by design |
| AdGuard/DiffBuilder | `2c395889e516` | Clean | Differential-update generator/updater candidate | Not admitted |
| AdGuard/ExtendedCss | `60bfb87fd541` | Clean | Extended-CSS parser/runtime reference | Pin ancestor; selected code exact; package manifest drifted |
| AdGuard/FilterListManager | `7577b19d671c` | Clean | Filter-list and update consumer candidate | Not admitted |
| AdGuard/FiltersDownloader | `a25d611e0bd9` | Clean | Downloader/preprocessor consumer candidate | Not admitted |
| AdGuard/KnowledgeBase | `f8718d375ed4` | Dirty | Product-facing syntax documentation | Reviewed pin ancestor; selected documentation blob exact at `HEAD` |
| AdGuard/NativeLibsCommon | `21626c330f33` | Clean | Unrelated native build infrastructure | Unmatched |
| AdGuard/RulesEditor | `613d18691fa1` | Clean | Editor tokenization, not an AST/runtime oracle | Unmatched |
| AdGuard/SafariConverterLib | `aad394473df7` | Clean | Safari conversion reference | Regex pin ancestor with selected blobs exact; reviewed extended-CSS pin and selected blobs exact |
| AdGuard/SafariConverterLib dependency: PunycodeSwift | `30a462bdb439` | Clean | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib dependency: swift-argument-parser | `41982a3656a` | Clean | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib dependency: swift-psl | `7ccee9d576d4` | Clean | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/Scriptlets | `5e4c27c51754` | Dirty | Scriptlet behavior reference | Reviewed pin ancestor; selected admitted blobs, including shared limited-value validation, exact at `HEAD` |
| AdGuard/diffupdates | `54c95f2ba46c` | Clean | Differential-update protocol specification | Not admitted |
| AdGuard/tsurlfilter | `0c3356a62d4c` | Dirty | AGTree and AdGuard JS/DNR reference | Both pins ancestors; all selected blobs exact |
| AdGuard/urlfilter | `61be1fa2c0cd` | Clean | AdGuard Go network/regex reference | Pin ancestor; selected blobs exact |
| Brave/adblock-lists | `3e360694c174` | Clean | Moving filter corpus | Not pinned by design |
| Brave/adblock-resources | `70528df4d81c` | Dirty | Resource and generated metadata reference | Exact pin and selected blobs; independently reviewed name additions |
| Brave/adblock-rust | `f14703e3ceaa` | Dirty | Brave typed cosmetic and Rust network engine | Pins ancestors; Cargo/engine drift; selected cosmetic blob exact |
| Brave/brave-core | `6a81a8aed6c3` | Unavailable | Brave consumer wiring reference | Pins ancestors; selected consumer, cosmetic, and iOS blobs exact |
| easylist | `348a02504418` | Clean | Moving ABP filter corpus | Not pinned by design |
| Eyeo/abp2dnr | `fc7f9306c505` | Clean | ABP DNR/RE2 reference | Exact pin and selected blobs; required Gitlinks exact |
| Eyeo/abp2dnr dependency: Abseil | `8028a87c96d` | Clean | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/abp2dnr dependency: RE2 | `1e44e72d31d` | Clean | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/extensions | `eea8d04247b9` | Dirty | ABP parser, cosmetic, and DNR reference | Both pins ancestors; selected parser, cosmetic, and DNR code exact; package manifest drifted |
| Mozilla/Firefox | `58d2c916b7bc` | Dirty | Firefox ETP Rust consumer reference | Pin ancestor; all selected blobs exact |
| OxiBelt/string2fingerprint | `1851a759f77f` | Clean | Unrelated text/anomaly-scoring project | Unmatched |
| uBlockOrigin/uAssets | `612408311736` | Clean | Moving uBO filter corpus | Not pinned by design |
| uBlockOrigin/uBOL-home | `88bf6d625b67` | Dirty | uBOL compiler/runtime reference | Pins ancestors; selected parent blobs exact |
| uBlockOrigin/uBOL-home/uBlock | `25949b66a46f` | Clean | Cached nested uBOL child | Cached child is an ancestor of the declared child pins, so the submodule checkout is not exact |
| uBlockOrigin/uBlock | `2025c1699cb1` | Clean | uBO parser/runtime/scriptlet reference | Pins ancestors; selected reference and extended-CSS blobs exact; regex/network `static-net-filtering.js` drifted |
| uBlockOrigin/uBlock.wiki | `ddb461b39f3e` | Clean | Explanatory uBO documentation | Exact pin and selected blobs |
| 0xCUB3/wBlock | `dedc42f7f220` | Dirty | wBlock AST/compiler/runtime/WebKit reference | Both pins ancestors; all selected blobs exact |

The 33 repositories produce these aggregate facts: 19 have one or more
admitted-manifest matches, 14 are unmatched corpus/spec/dependency/unrelated
worktrees, 10 are dirty, one has unavailable bounded cleanliness status, and
14 have pin or selected-blob drift. “Dirty” is independent from committed
object identity; neither dirty state, ancestry, nor selected-blob drift alone
is a parser or compatibility failure.

## Reviewed evidence admitted across the closeout

| Area | Manifest snapshot | Exact reviewed evidence | Decision and boundary |
| --- | --- | --- | --- |
| Safari affinity/advanced gates | 2026-12-18 | Commit `aad394473df70a18e92c6ade5bb90e6cc8af4df6`; selected `AffinityRulesGrouper.swift` blob `d03fde871825173c311cdc23c4c579accf9a7f2c`; GPL-3.0 license blob `e72bfddabc15be5718a7cc061ac10e47741d8219` | Admit the grouper as behavior-only evidence for bare affinity closes and current `!#safari_advanced` gating. This does not add generated support or browser execution claims. |
| AdGuard shared limited values | 2026-12-10 | Commit `f7bbcc42553d8398e6a8780ef885848172f70dd5`; selected `src/helpers/limited-value-utils.ts` blob `eb01179cb6b250af0d2c17c5c9a63dde25935999`; GPL-3.0 license blob `e72bfddabc15be5718a7cc061ac10e47741d8219` | Admit independently authored shared cookie/storage facts into the generated compatibility model after focused review. No GPL implementation text or payload is copied. |
| Brave/wBlock hosts cardinality | 2026-12-11 / 2026-12-18 | Brave `adblock-rust` commit `1108c61472dd5a29ae56388ee936048c4fe5a69f`, selected `src/lists.rs` blob `9b502959d2461c4b3ef1f76d442c90032009f267`; wBlock commit `f00169f643a6b550c411697a0708e7f1cb0370b8`, selected `parse/network.rs` blob `7c7da6ba3242e43404e72ddda177490552906231` | Admit only the independently checked fact that each consumer accepts at most one hostname after the IP in hosts mode. The owned AST remains multi-host, Firefox remains unsupported, and no MPL/GPL parser implementation is copied. |
| Brave resource pairing | 2026-12-22 | `adblock-resources` commit `70528df4d81c381d5b8073eabe52f3a9ef64489c`, MPL-2.0 license blob `a612ad9813b006ce81d1ee438dd784da99a54007`, `metadata.json` blob `557a4ae991632af9407aba030595c68fdebadfdb`, and generated `dist/resources.json` blob `4ebcae8d087fd3cefa5c685a6224c50c932827a7`, paired with Brave Core `205f36d6a4f3a7894682e7b5c4a0df6dcdd3c064` and `adblock-rust` `1108c61472dd5a29ae56388ee936048c4fe5a69f` | Admit a 63-name catalog after the three added JavaScript resource names resolve in all six focused redirect/scriptlet lookups. Argument contracts remain unknown, and no MPL payload or implementation enters generated compatibility data. |
| wBlock delivery and trust lanes | 2026-12-18 | Commit `f00169f643a6b550c411697a0708e7f1cb0370b8`; selected `parse/cosmetic.rs` blob `3b91b3cdcdd362a5b61330d725652e1f45cf87da`, `compile/mod.rs` blob `d83c4f89139761bfd2387a8d9508e34237505477`, `RemoveParamDNRRuleGenerator.swift` blob `2e33673f934717f3d8e6012f913b27b9f20cac3e`, `RedirectDNRRules.swift` blob `e0c0ffc4b384e9c7936dd2db77223bf137ee3aa0`, and `RedirectResourceCatalog.swift` blob `e1782228982ebdadf9e18247a96f78ee0992422d`; GPL-3.0-or-later license blob `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7` | Admit independently authored facts only: native WebKit versus extension-runtime/drop boundaries, trusted-list and limited-value gating, and Safari DNR redirect/removeparam/uritransform handling with its 112 redirect names. `redirect-rule` depends on whole-list context and is not admitted for a single rule. No GPL implementation or payload is copied. |
| AdGuard product documentation | 2026-12-09 | Commit `d02b3373b231fbe2ac34e967d1d8b5278d3d63bc`; selected documentation blob `afaa10b183012a23f72d332774ebd65b4aad5931`; `UNDECLARED-REFERENCE-ONLY` | Refresh the exact documentation source after review of the changed `$reason`, exception-precedence, MV3 `$removeparam`, and `!#include` descriptions. Documentation remains product evidence, not a generic semantic or conversion contract. |

These entries meet the source-manifest requirements only for their exact
committed objects. Later cached `HEAD` movement by itself did not refresh a
pin: the Safari extended-CSS, Scriptlets, and Knowledge Base pins moved because
the listed blobs, license posture, authority, and focused behavior were
reviewed.

## Confirmed consistency

- AdGuard AGTree, urlfilter, Safari regex, and selected Safari extended-CSS
  blobs retain their reviewed identities. The Safari extension pin adds only
  the reviewed grouper classification/gating evidence.
- The Scriptlets converter, validator, JSONPath, cookie/storage helpers, shared
  limited-value utility, and wiki selected blobs are exact at the reviewed
  commit.
- Eyeo's selected ABP parser, cosmetic, DNR, RE2, and Abseil code objects
  remain exact. `eyeo/extensions` has moved and is dirty, but only its selected
  package manifest differs; the selected implementation blobs are unchanged.
  `abp2dnr` and its required Gitlinks are exact pins.
- Firefox's selected ETP engine and Content Classifier wrapper blobs remain
  exact despite unrelated top-level movement and dirty cache state.
- Brave Core's selected consumer/resource/iOS blobs remain exact at the
  committed `HEAD`; the cache's bounded cleanliness result is unavailable.
  The exact provider deserializes the reviewed resource bundle into the exact
  `adblock-rust` storage, so the paired `70528df4d81c` resource names can be
  observed without importing payload implementation.
- wBlock's selected parser, compiler, cosmetic, runtime, and WebKit blobs remain
  exact at the committed `HEAD`, independently of its dirty cache state.
- uBO's selected procedural parser and MV2 runtime remain exact for the
  extended-CSS pin. The separate regex/network pin still detects the selected
  `static-net-filtering.js` drift.

These facts preserve the separation between parse/normalize, static
compatibility, optional engine observation, host planning, and
browser/platform execution. None establishes an actual browser installation
or match.

## Review-required differences and deferrals

| Area | Exact observation | Current contract decision |
| --- | --- | --- |
| Brave engine | The newer committed `HEAD` changes the selected Cargo manifest and engine blob, while the selected cosmetic code remains exact | Keep the reviewed pins; require separate focused consumer/matching evidence before refresh |
| Eyeo chronology | The cached `eyeo/extensions` `HEAD` is newer than the previously recorded prefix and the worktree is dirty, but the selected parser/cosmetic/DNR implementation blobs are exact | Record ancestry plus package-manifest drift separately from implementation identity; do not promote the cache `HEAD` |
| Scriptlets chronology | The cache moved past the reviewed shared-value commit and is dirty | The selected reviewed blobs remain exact at `HEAD`, but later unrelated movement is not a pin change |
| Knowledge Base chronology | The cache moved past the reviewed documentation commit and is dirty | The selected document remains exact at `HEAD`; later translations or repository movement do not broaden its authority |
| uBOL nested child | The cached nested `uBlock` checkout is an ancestor of the declared child pins, while the parent selected blobs remain exact | The nested checkout is not an exact admitted child; require a matching Gitlink checkout before child execution |
| Other selected drift | AdGuard ExtendedCss has package-manifest drift, and uBO has network-code drift | Keep those claims at the existing selected pins pending focused behavior review |
| `$reason` | The refreshed product document describes product-specific support and limitations | Keep generic lexical retention and independently admitted consumer spelling-stage facts; defer a generic value semantic, cross-product compatibility, semantic validation, and conversion contract. A consumer stage row is not a generic AGTree or AdGuard contract. |

## Non-actions

This closeout does not:

- promote a newer commit solely because it is cached at `HEAD`;
- copy Brave resource payloads or claim argument contracts;
- change parser behavior, validators, converters, or runtime behavior in this
  final documentation layer; the behavior described here is already present in
  the ten reconciled implementation layers;
- copy a GPL or MPL implementation, payload, generated catalog, or source text;
- generalize an adapter stage across engines;
- equate parser acceptance, static support, matching, conversion, or host
  planning with browser execution;
- execute or install WebKit, Chromium, Gecko, Safari, Firefox, Brave, or any
  other browser/platform runtime;
- admit unreviewed TypeScript AGTree behavior merely because an upstream symbol
  or later README describes it; or
- treat a moving filter corpus as a normative support matrix; or
- admit `string2fingerprint`, editor tooling, native build infrastructure, or
  resolved Swift build dependencies as product references.
