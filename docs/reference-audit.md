# Cached reference audit

## Purpose

This is the sanitized cached-reference inventory refreshed from the supplied
external cache on `2027-01-01`. It supersedes the `2026-12-22`
closeout inventory while retaining that date's admitted-source review. The
audit date is distinct from the per-source manifest snapshot dates. It
inventories all 40 observable repositories, worktrees, bare repositories, and
Gitlinks and compares committed `HEAD` and object identities with the admitted
manifests:

- `tools/reference-sources.toml`
- `tools/regex-oracle-sources.toml`
- `tools/extended-css-oracle-sources.toml`

These exact manifests and their selected-object identities are the authority
for reviewed pins and generated support claims. The 2027-01-01 cache audit is
only a sanitized committed-`HEAD` and Gitlink snapshot: a descendant checkout,
ancestry relation, unreviewed selected blob, or moving corpus never changes an
admitted pin. `tools/committed-head-resource-sources.toml` and
`tools/fixtures/committed-head-conformance.jsonl` are the bounded provenance and
contract ledgers for the reviewed resource/engine snapshot, not replacement
manifest authority.

Run `python3 tools/reference_audit.py` to reproduce the inventory against
another explicit cache. Manifest and Gitlink comparisons use committed
`HEAD`, tree, blob, ancestry, and Gitlink object reads. Cleanliness is reported
separately and is never selected-blob evidence. The audit does not copy or
emit third-party source text. Git subprocesses disable replacement objects,
grafts, lazy fetching, and external Git configuration. Gitfiles, linked-worktree
common directories, metadata paths, object stores, alternates, and `core.worktree`
must remain inside the explicit audit root; external metadata symlinks are
rejected before Git runs. Metadata, Gitlink trees, and output are bounded in
aggregate. Failed status reads are reported unavailable rather than clean.
A cached `HEAD` is not an admitted pin. Ancestry or selected-blob drift is
freshness evidence only until the relevant adapter, fixture, provenance, and
product contract have been reviewed.

## Classification

`HEAD` and Gitlink values below are identifying prefixes of exact
40-character Git objects. A dash means that no checkout `HEAD` exists.
“Dirty” describes the cache state only; selected-blob comparisons still come
from committed objects. “N/A” covers bare repositories and uninitialized
Gitlinks, where worktree cleanliness does not apply. “Unavailable” means the
bounded status inspection could not complete.

| Cached entry | Kind | `HEAD` / Gitlink OID | Cache state | Classification | Manifest comparison |
| --- | --- | --- | --- | --- | --- |
| AdGuard/AdguardFilters | Worktree | `b909a7bbd249` | Dirty | Moving filter corpus | Not pinned by design |
| AdGuard/DiffBuilder | Worktree | `2c395889e516` | Dirty | Differential-update generator/updater candidate | Not admitted |
| AdGuard/ExtendedCss | Worktree | `60bfb87fd541` | Dirty | Extended-CSS parser/runtime reference | Pin ancestor; selected-blob drift at `HEAD` |
| AdGuard/FilterListManager | Worktree | `7577b19d671c` | Dirty | Filter-list and update consumer candidate | Not admitted |
| AdGuard/FiltersDownloader | Worktree | `a25d611e0bd9` | Dirty | Downloader/preprocessor consumer candidate | Not admitted |
| AdGuard/KnowledgeBase | Worktree | `17fe56f9f682` | Dirty | Product-facing syntax documentation | Reviewed pin ancestor; selected blob exact at `HEAD` |
| AdGuard/NativeLibsCommon | Worktree | `618680850e13` | Dirty | Unrelated native build infrastructure | Unmatched |
| AdGuard/RulesEditor | Worktree | `613d18691fa1` | Dirty | Editor tokenization, not an AST/runtime oracle | Unmatched |
| AdGuard/SafariConverterLib | Worktree | `83db39f36809` | Clean | Safari conversion reference | Both pins ancestors; all selected blobs exact |
| AdGuard/SafariConverterLib/.build/checkouts/PunycodeSwift | Worktree | `30a462bdb439` | Dirty | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib/.build/checkouts/swift-argument-parser | Worktree | `41982a3656a` | Dirty | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib/.build/checkouts/swift-psl | Worktree | `7ccee9d576d4` | Dirty | Generated build dependency | Package-resolved dependency, not admitted |
| AdGuard/SafariConverterLib/.build/repositories/PunycodeSwift-998d5214 | Bare | `810da54dfd48` | N/A | Swift package bare cache | Package cache, not admitted |
| AdGuard/SafariConverterLib/.build/repositories/swift-argument-parser-54a11a8d | Bare | `56a2bc5f22e` | N/A | Swift package bare cache | Package cache, not admitted |
| AdGuard/SafariConverterLib/.build/repositories/swift-psl-279729a8 | Bare | `c9a6099ba8c1` | N/A | Swift package bare cache | Package cache, not admitted |
| AdGuard/Scriptlets | Worktree | `5a6470cb4d74` | Dirty | Scriptlet behavior reference | Reviewed pin ancestor; selected admitted blobs exact at `HEAD` |
| AdGuard/diffupdates | Worktree | `54c95f2ba46c` | Dirty | Differential-update protocol specification | Not admitted |
| AdGuard/tsurlfilter | Worktree | `696239691571` | Dirty | AGTree and AdGuard JS/DNR reference | Both pins ancestors; AGTree blobs exact; AdGuard selected-blob drift at `HEAD` |
| AdGuard/urlfilter | Worktree | `61be1fa2c0cd` | Dirty | AdGuard Go network/regex reference | Pin ancestor; selected blobs exact |
| brave/adblock-lists | Worktree | `6a7d61fdc806` | Dirty | Moving filter corpus | Not pinned by design |
| brave/adblock-resources | Worktree | `f86113be156d` | Dirty | Resource and generated metadata reference | Exact pin and selected blobs; dirty working state is not used |
| brave/adblock-rust | Worktree | `e164df59a751` | Dirty | Brave typed cosmetic and Rust network engine | Exact 0.14 pin is the Core-vendored ancestor; the selected engine blob drifts at `HEAD`, so the descendant is not substituted |
| brave/brave-core | Worktree | `ee3f4559181d` | Unavailable | Brave consumer wiring reference | Exact pin and selected blobs; bounded cleanliness remains unavailable |
| easylist | Worktree | `fb7c319661a9` | Dirty | Moving ABP filter corpus | Not pinned by design |
| Eyeo/abp2dnr | Worktree | `fc7f9306c505` | Clean | ABP DNR/RE2 reference | Exact pin and selected blobs; required Gitlinks exact |
| Eyeo/abp2dnr/abseil-cpp | Gitlink checkout | `8028a87c96d` | Clean | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/abp2dnr/re2 | Gitlink checkout | `1e44e72d31d` | Clean | Required native dependency Gitlink | Exact submodule pin |
| Eyeo/extensions | Worktree | `7deee23a5cba` | Dirty | ABP parser, cosmetic, and DNR reference | Both pins ancestors; selected-blob drift at `HEAD` |
| Mozilla/Firefox | Worktree | `34584aaaffc3` | Dirty | Firefox ETP Rust consumer reference | Pin ancestor; selected blobs exact |
| OxiBelt/string2fingerprint | Worktree | `11937caacd98` | Dirty | Unrelated text/anomaly-scoring project | Unmatched |
| uBlockOrigin/uAssets | Worktree | `c7eed69a6480` | Dirty | Moving uBO filter corpus | Not pinned by design |
| uBlockOrigin/uBOL-home | Worktree | `5705e9eec17e` | Dirty | uBOL compiler/runtime reference | Pins ancestors; selected parent blobs exact |
| uBlockOrigin/uBOL-home/publish-extension | Gitlink only | `9f60f73580e5` | N/A | Uninitialized nested build Gitlink | Committed Gitlink observed; checkout unavailable |
| uBlockOrigin/uBOL-home/uBlock | Gitlink checkout | `25949b66a46f` | Dirty | Cached nested uBOL child | Checkout is an ancestor of declared child pins and its committed parent Gitlink |
| uBlockOrigin/uBlock | Worktree | `c25d489eaa34` | Dirty | uBO parser/runtime/scriptlet reference | Three pins ancestors; reference and extended-CSS blobs exact; regex/network selected drift |
| uBlockOrigin/uBlock.wiki | Worktree | `c7a82a32653c` | Clean | Explanatory uBO documentation | Pin ancestor; selected blobs exact |
| uBlockOrigin/uBlock/platform/mv3/extension/lib/codemirror/codemirror-ubol | Gitlink only | `b270fb629998` | N/A | Uninitialized extension Gitlink | Committed Gitlink observed; checkout unavailable |
| uBlockOrigin/uBlock/platform/mv3/extension/lib/s14e-serializer | Gitlink only | `1f028eb315c1` | N/A | Uninitialized extension Gitlink | Committed Gitlink observed; checkout unavailable |
| uBlockOrigin/uBlock/publish-extension | Gitlink only | `9f60f73580e5` | N/A | Uninitialized extension Gitlink | Committed Gitlink observed; checkout unavailable |
| 0xCUB3/wBlock | Worktree | `56af0e46d3dcc` | Dirty | wBlock AST/compiler/runtime/WebKit reference | Both pins ancestors; selected-blob drift at `HEAD` |

The 40 entries comprise 30 worktrees, three bare package caches, three
initialized Gitlink worktrees, and four Gitlinks without a checkout. Nineteen
entries have one or more admitted-manifest matches, 21 are unmatched, 27
worktrees are dirty, five are clean, one bounded cleanliness inspection is
unavailable, and seven entries have no applicable worktree cleanliness. Fourteen
matched entries have pin or selected-blob drift. Seven committed Gitlinks were
observed. Five repository tree scans were incomplete because a recursive
committed object was unavailable; the report records that limitation rather
than substituting index or working-tree data. “Dirty” is independent from
committed object identity; neither dirty state, ancestry, missing objects, nor
selected-blob drift alone is a parser or compatibility failure.

## Committed-`HEAD` closeout

The final fixture closes 18 cases over eight exact committed source heads and
five products with 56 checks:

| Evidence lane | Checks | Meaning |
| --- | ---: | --- |
| Parser/AST | 17 | Owned parse, AST, and generate behavior at the public Rust surface |
| Static | 13 | Exact catalog, validation, trust, stage, and provenance facts |
| Engine | 11 | Separately observed parser/compiler/translator/matcher results or explicit engine unavailability |
| Host | 4 | Typed Safari list plans and wBlock raw-JavaScript handoffs owned by the caller |
| Browser | 4 | Explicitly unavailable Safari/Brave/WebKit browser or platform execution |

Forty-three checks pass against owned code or separately observed engine
contracts. Two checks remain explicit semantic xfails for the unsupported
AdGuard maximum-length drop and quoted-empty all-scriptlet exception. Three are
source/provenance ledgers only: the unavailable exact uBOL child checkout, the
external wBlock DNR-only URI-transform stage, and post-pin wBlock
cosmetic/compiler drift. Eight engine/browser checks are unavailable. No
ledger or unavailable result is represented as parser, compatibility, host, or
browser success.

The fixed owned/static closeout includes the exact uBO/uBOL 100-scriptlet and
51-redirect catalogs, Brave's exact 68 redirect/scriptlet names, wBlock's
150-scriptlet and 112-redirect catalogs, consumer hosts cardinality, exact
modifier/delivery stages, typed wBlock/Safari host handoffs, and wBlock DNR
trust gates and whole-action/type conflicts. The exact Brave pair is Core
`ee3f4559181dc725b552a1b95bb40cbac80e1eb7`, vendored adblock-rust 0.14.0
`c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9`, and resources
`f86113be156df2728634820d8b53fbda6d7da84f`.

## Reviewed evidence admitted across the closeout

| Area | Manifest snapshot | Exact reviewed evidence | Decision and boundary |
| --- | --- | --- | --- |
| Safari affinity/advanced gates | 2026-12-18 | Commit `aad394473df70a18e92c6ade5bb90e6cc8af4df6`; selected `AffinityRulesGrouper.swift` blob `d03fde871825173c311cdc23c4c579accf9a7f2c`; GPL-3.0 license blob `e72bfddabc15be5718a7cc061ac10e47741d8219` | Admit the grouper as behavior-only evidence for bare affinity closes and current `!#safari_advanced` gating. This does not add generated support or browser execution claims. |
| uBO/uBOL committed resource surfaces | 2027-01-01 | uBO `c25d489eaa34bf97d1188d5cf0ac1b0de0e76452` committed registrations and uBOL parent `5705e9eec17ee113608b48526857cb5f2dc73bca` selected blobs | Admit exactly 100 scriptlet and 51 redirect identities for both owned static target surfaces after focused representative alias, trust, and exception/badfilter checks. The exact uBOL child checkout is not available for engine execution. |
| Typed host handoffs | 2026-12-18 | Reviewed wBlock raw-`#%#` list-trust facts and Safari affinity/advanced selected blobs at the admitted pins above | Admit source-ordered, typed host-owned plans for wBlock raw JavaScript and AdGuard Safari filtering. They emit neither executable JavaScript, DNR/browser JSON, installation, nor browser behavior. |
| AdGuard shared limited values | 2026-12-10 | Commit `f7bbcc42553d8398e6a8780ef885848172f70dd5`; selected `src/helpers/limited-value-utils.ts` blob `eb01179cb6b250af0d2c17c5c9a63dde25935999`; GPL-3.0 license blob `e72bfddabc15be5718a7cc061ac10e47741d8219` | Admit independently authored shared cookie/storage facts into the generated compatibility model after focused review. No GPL implementation text or payload is copied. |
| Brave/wBlock hosts cardinality | 2027-01-01 / 2026-12-18 | Brave `adblock-rust` commit `c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9`, selected `src/lists.rs` blob `e9ec880adaea6b69450efa9e6e2881aa31999d21`; wBlock commit `f00169f643a6b550c411697a0708e7f1cb0370b8`, selected `parse/network.rs` blob `7c7da6ba3242e43404e72ddda177490552906231` | Admit only the independently checked fact that each consumer accepts at most one hostname after the IP in hosts mode. The owned AST remains multi-host, Firefox remains unsupported, and no MPL/GPL parser implementation is copied. |
| Brave resource pairing | 2027-01-01 | `adblock-resources` commit `f86113be156df2728634820d8b53fbda6d7da84f`, MPL-2.0 license blob `a612ad9813b006ce81d1ee438dd784da99a54007`, `metadata.json` blob `3d51c8a40d79b93bd9f6e26739ba88d1e48a0e50`, and generated `dist/resources.json` blob `bd7bd229875e61ebd3e05129c12eb88ed5a11a38`, paired with Brave Core `ee3f4559181dc725b552a1b95bb40cbac80e1eb7` and its exact vendored `adblock-rust` `c69c8156e8eaa3bdf66545127e3c1915fe7dd7a9` | Admit a 68-name catalog after focused parser, redirect, scriptlet, and Apple content-blocking observations pass through the exact 0.14.0 pair. Argument contracts remain unknown, and no MPL payload or implementation enters generated compatibility data. |
| wBlock delivery and trust lanes | 2026-12-18 | Commit `f00169f643a6b550c411697a0708e7f1cb0370b8`; selected `parse/cosmetic.rs` blob `3b91b3cdcdd362a5b61330d725652e1f45cf87da`, `compile/mod.rs` blob `d83c4f89139761bfd2387a8d9508e34237505477`, `RemoveParamDNRRuleGenerator.swift` blob `2e33673f934717f3d8e6012f913b27b9f20cac3e`, `RedirectDNRRules.swift` blob `e0c0ffc4b384e9c7936dd2db77223bf137ee3aa0`, and `RedirectResourceCatalog.swift` blob `e1782228982ebdadf9e18247a96f78ee0992422d`; GPL-3.0-or-later license blob `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7` | Admit independently authored facts only: native WebKit versus extension-runtime/drop boundaries, trusted-list and limited-value gating, and Safari DNR redirect/removeparam/uritransform handling with its 112 redirect names. `redirect-rule` depends on whole-list context and is not admitted for a single rule. No GPL implementation or payload is copied. |
| AdGuard product documentation | 2026-12-09 | Commit `d02b3373b231fbe2ac34e967d1d8b5278d3d63bc`; selected documentation blob `afaa10b183012a23f72d332774ebd65b4aad5931`; `UNDECLARED-REFERENCE-ONLY` | Refresh the exact documentation source after review of the changed `$reason`, exception-precedence, MV3 `$removeparam`, and `!#include` descriptions. Documentation remains product evidence, not a generic semantic or conversion contract. |

These entries meet the source-manifest requirements only for their exact
committed objects. Later cached `HEAD` movement by itself did not refresh a
pin: the Safari extended-CSS, Scriptlets, and Knowledge Base pins moved because
the listed blobs, license posture, authority, and focused behavior were
reviewed.

## Confirmed consistency

- AdGuard AGTree, urlfilter, Safari regex, and selected Safari extended-CSS
  blobs retain their reviewed identities at the refreshed `HEAD`s. The Safari
  extension pin adds only the reviewed grouper classification/gating evidence.
- The Scriptlets converter, validator, JSONPath, cookie/storage helpers, shared
  limited-value utility, and wiki selected blobs are exact at the refreshed
  `HEAD`.
- `abp2dnr` and its required RE2 and Abseil Gitlinks remain exact pins.
- Firefox's selected ETP engine and Content Classifier wrapper blobs remain
  exact despite unrelated top-level movement and dirty cache state.
- Brave Core's refreshed `HEAD` is the reviewed exact consumer pin. Its vendor
  objects match the exact upstream 0.14.0 commit, while bounded cache
  cleanliness remains unavailable and is not a source of evidence.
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
| Brave engine and resources | The refreshed Core pin vendors `adblock-rust` `c69c8156...`, while `adblock-resources` `f86113be...` supplies 68 names | Use the exact committed pair and exact resource bundle; do not substitute descendant upstream `adblock-rust`, infer browser/iOS execution, or treat dirty cache state as evidence |
| Eyeo chronology | The refreshed `eyeo/extensions` `HEAD` is dirty and selected parser/cosmetic/DNR evidence differs; its `abp2dnr` parent and required Gitlinks remain exact | Do not promote the extensions cache `HEAD`; preserve the exact native dependency evidence |
| Scriptlets chronology | The cache moved past the reviewed shared-value commit and is dirty | The selected reviewed blobs remain exact at `HEAD`, but later unrelated movement is not a pin change |
| Knowledge Base chronology | The cache moved past the reviewed documentation commit and is dirty | The selected document remains exact at `HEAD`; later translations or repository movement do not broaden its authority |
| uBOL nested child | The cached nested `uBlock` checkout is an ancestor of the declared child pins, while the parent selected blobs remain exact | The nested checkout is not an exact admitted child; require a matching Gitlink checkout before child execution |
| Other selected drift | AdGuard ExtendedCss, tsurlfilter behavior evidence, uBO network code, and wBlock differ at refreshed `HEAD` in one or more selected objects | Keep the reviewed pins pending focused behavior review; ancestry does not refresh selected evidence |
| wBlock post-pin cosmetic/compiler drift | `56af0e46...` moves selected cosmetic/compiler blobs while retaining the exact network parser and redirect catalog blobs from the reviewed pin | Keep the new blobs deferred for focused review; fixed owned DNR trust/conflict behavior is not claimed as head or browser execution |
| Local corpus audits | Available corpora move independently and are not admitted source pins | Keep their parse/generate/validate aggregates descriptive and non-normative; never use them as a compatibility catalog or engine/browser result |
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
- execute an unavailable exact uBOL child Gitlink, or claim its engine result
  from parent-tree evidence;
- execute or install WebKit, Chromium, Gecko, Safari, Firefox, Brave, or any
  other browser/platform runtime;
- admit unreviewed TypeScript AGTree behavior merely because an upstream symbol
  or later README describes it; or
- treat a moving filter corpus as a normative support matrix; or
- admit `string2fingerprint`, editor tooling, native build infrastructure, or
  resolved Swift build dependencies as product references.
