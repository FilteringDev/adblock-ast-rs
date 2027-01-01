# Contributing to adblock-ast-rs

Thanks for helping develop the Rust implementation of AGTree. Treat the
TypeScript AGTree package as the behavior reference, but implement behavior in
idiomatic Rust with explicit tests rather than translating syntax line by line.

Use repository-relative paths in documentation, issues, commands, and pull
request notes. Run development commands from the repository root.

## Repository layout

| Path | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Package metadata, locked dependencies, lint policy, and toolchain. |
| `src/lib.rs` | Public crate modules and crate-level documentation. |
| `src/nodes.rs` | Shared AST model. |
| `src/parser/` | Rule, filter-list, comment, cosmetic, and network parsers. |
| `src/generator/` | AST-to-filter-list serialization. |
| `src/converter/` | Syntax conversion implemented over stable AST values. |
| `src/pipeline/` | Default-enabled, optional-feature-gated bounded Tokio streaming. |
| `src/validator.rs`, `src/compatibility_tables/` | Compatibility-aware validation and support data. |
| `src/tokenizer.rs`, `src/utils.rs`, internal `src/ast_utils.rs` | Shared lexical, general, and AST-specific helpers. |
| `src/errors.rs`, `src/version.rs` | Public error and version types. |
| `tests/` | Integration tests through the public API. |
| `docs/` | Architecture and porting contracts. |
| `.github/workflows/` | CI definitions. |

## Contribution workflow

1. Identify the responsibility that owns the behavior before changing files.
2. Make the smallest complete change that preserves documented behavior.
3. Add or update focused regression tests whenever behavior changes. Test
   public entry points and affected implementation paths.
4. Add Rust documentation for public APIs, update `README.md` for user-visible
   usage, and update `docs/` when a contract or architecture boundary changes.
5. Run the complete relevant checks below. Record checks that could not run and
   do not hide unrelated failures.
6. Keep generated output, local editor configuration, and temporary fixtures
   out of commits.

The repository implements the owned AST, synchronous parser/generator,
compatibility tables, validator, converter, and bounded Tokio pipeline. It is
not a claim of full TypeScript AGTree parity: unsupported constructs must be
reported with typed errors, and documentation must distinguish proven behavior
from intentional non-goals. Do not expose placeholder APIs.

## Toolchain and checks

Use the toolchain pinned in `rust-toolchain.toml`:

```sh
python3 tools/check_line_count.py
cargo fmt --all --check
cargo build --all-targets --all-features --locked
cargo test --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked
```

The two Clippy commands are intentional. The first covers every feature and the
second covers the default feature set. Also run the complete no-default
boundary:

```sh
cargo build --all-targets --no-default-features --locked
cargo test --no-default-features --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --no-default-features --no-deps --locked
```

Run `cargo fmt --all` only to apply formatting, then rerun the check.

### Maintained-code line count

Maintained Rust, Python, JavaScript, shell, Swift, and Go files under `src/`,
`tests/`, and `tools/` are limited to 1,000 physical lines by
`.github/line-count-policy.toml`. The limit counts blank lines and comments;
LF, CRLF, and CR line endings each represent one line, and an unterminated
final line is counted. Exactly 1,000 lines pass. The checked-in generated
compatibility table has one explicit policy exclusion because its generator,
rather than the generated output, is the maintained source of truth.

Check changed or newly added files while iterating:

```sh
python3 tools/check_line_count.py --files path/to/file.rs path/to/test.py
```

Check the complete tracked scope before finishing a change:

```sh
python3 tools/check_line_count.py
```

The checker fails on invalid policy, unreadable scoped files, and files above
the configured maximum. It emits GitHub Actions annotations automatically in
CI. `check.yml` runs the complete tracked-scope check as a required pull-request
gate.

The current MSRV and pinned toolchain are both `1.100.1`. Change
`rust-toolchain.toml`, `Cargo.toml`, and the documented compatibility policy
together when the MSRV moves. CI installs the checked-in toolchain from
`rust-toolchain.toml` and uses `--locked`.

## Module and API organization

Keep each module focused on one responsibility. Public functionality belongs
in the crate root only when it is a stable entry point; otherwise expose it
through the owning module. Preserve the flow `parser -> AST -> generator`.
Parser and generator behavior should be verified with round-trip tests, while
conversion and validation should consume the same AST rather than reparsing
text independently.

The root is a curated allow-list for the AGTree v5-style entry-point vocabulary:
pipeline parser/generator/converter/validator types, implemented AST nodes and
discriminants, platform registry types, walker types, and public errors. Do not
replace it with wildcard re-exports or expose internal parser buffer layouts.
Structural composition belongs under `parser`; bounded Tokio I/O remains under
the feature-gated `pipeline` module.

Add a public API only with rustdoc, an error contract, and focused tests.
Use source spans that describe byte ranges consistently. Prefer typed errors
over stringly typed failures. Do not use `unsafe` unless a reviewed contract
requires it; the crate currently denies unsafe code.

Platform compatibility is injected explicitly. Do not add process-global
mutable platform registration. User-defined platform/group support must retain
independently tagged network modifier, cosmetic modifier, scriptlet, redirect,
selector, JSONPath, and trust capabilities; unknown support must fail closed.

Compatibility data is a separate responsibility. Keep product and syntax
knowledge in `compatibility_tables` instead of embedding special cases in
parsers. Update generated compatibility documents from authoritative data
when that data is introduced.

## Tests and temporary data

Keep unit tests next to implementation details and integration tests under
`tests/`. A test should exercise the user-visible entry point and the relevant
edge cases rather than restating implementation constants.

For parsers, cover valid input, malformed input, all supported line endings,
location boundaries, tolerant versus strict behavior, and parse/generate
round trips. For converters and validators, cover unchanged output, successful
conversion, unsupported syntax, invalid input, and platform-specific behavior.

Use unique temporary directories for generated fixtures and clean them up even
when a test fails. Do not commit files from `target/`.

## Dependency additions

Record why a dependency is needed, alternatives considered, affected features,
license, maintenance status, target/MSRV compatibility, and unsafe-code impact.
Prefer a focused dependency only after the behavior is specified. Keep optional
capabilities behind Cargo features and test each feature independently.

Review the complete `Cargo.lock` delta. Do not use an unpinned Git dependency.

## External behavior references

AGTree, AdGuard documentation/scriptlets, and uBlock are behavior references,
not vendored dependencies. Do not add reference checkouts, git submodules,
downloaded patches, or third-party implementation copies to this repository.
The crate's normal build and tests must work with every reference environment
variable unset and must not perform reference downloads. Optional Python
oracle tooling is outside the Cargo dependency graph and is not a crate
runtime capability. The final contract distinguishes Rust
parse/normalization, generated static compatibility, optional headless-engine
observation, host-owned runtime plans, and browser/platform execution. These
outcomes are not interchangeable. Required Cargo/package/`check.yml` jobs never
require an external root; the scheduled or manual reference workflows isolate
exact roots in runner temporary storage. See the
[conformance evidence and pin audit](docs/architecture.md#conformance-evidence-and-pin-audit).
The 2027-01-01 closeout reconciles all six stacked PR #132 layers and records
the exact 40-entry cache inventory, seven committed Gitlinks, 18 committed-HEAD
fixtures, and 56 parser/static/engine/host/browser checks. Keep that contract
synchronized across `README.md`, `docs/architecture.md`,
`docs/reference-audit.md`, `CHANGELOG.md`, public rustdoc, committed-HEAD
fixture tests, and the oracle workflow path filters. Manifest snapshot dates
and selected pins are the review authority for source evidence. The audit date
describes the sanitized committed-object snapshot, and moving cached `HEAD`,
corpus, or ancestry evidence never refreshes a pin or implies browser
execution or an AGTree-equivalence claim.

Use `tools/reference-sources.toml` for public repository URLs, exact 40-character
commits, selected blob hashes, licenses, admitted use, and authority. GPL and
undeclared sources are admitted for behavior reference only. For optional local
conformance work, clone the public references outside this repository and set:

- `ADBLOCK_AST_AGTREE_ROOT`
- `ADBLOCK_AST_KNOWLEDGE_BASE_ROOT`
- `ADBLOCK_AST_SCRIPTLETS_ROOT`
- `ADBLOCK_AST_UBO_ROOT`
- `ADBLOCK_AST_UBO_WIKI_ROOT`

Then run:

```sh
python3 tools/reference_check.py verify
python3 tools/reference_check.py verify \
  --manifest tools/agtree-public-surface-sources.toml
python3 tools/generate_compatibility_tables.py --check
tools/run-with-references.sh <build-or-debug-command>
```

The AGTree v5-alpha public-surface reference and the separately pinned
behavior/compatibility baseline are different authorities. Do not lift the
ordinary baseline merely because a newer 5.x README or tag changed. Add an
independent fixture and review its exact code/test behavior before changing the
pin.

The verifier rejects roots inside the project, dirty or shallow authoritative
checkouts, unpinned commits, mismatched selected blobs, copied selected blobs,
nested Git metadata, and forbidden reference paths. CI uses the separate
`reference-conformance.yml` workflow, where pinned `actions/checkout` steps
populate staging directories before they are moved to the runner's temporary
directory. The workflow never uploads or packages those checkouts.

Run `python3 tools/reference_check.py check-repository` and
`python3 tools/reference_check.py check-workflow`; run
`python3 tools/reference_check.py check-package` before committing changes that
touch external-reference or compatibility-data tooling. The scheduled
reference workflow also reports pin drift through
`python3 tools/reference_check.py pin-freshness` without silently changing any
pin. GPL-3.0 reference implementations may inform independently written
behavior tests, but their code or generated catalogs must not be copied into the
Apache-2.0 crate.

An optional cached-reference inventory can compare an external directory of
Git worktrees against all admitted pin manifests without reading source text:

```sh
python3 tools/reference_audit.py /path/to/reference-cache \
  --label local-reference-cache \
  --report /path/to/reference-audit.json
```

The audit discovers nested Git worktrees, reports exact-pin and ancestry
relations, compares selected blob identities at both the pin and cached `HEAD`,
and records exact submodule-pin matches. It rejects project-internal roots,
symlinks in the traversal and `.git` entries, and reports that exceed its
repository, traversal, Git-output, or serialized-report bounds. Its output
omits external absolute paths and third-party source contents. It is freshness
and coverage evidence only: cached `HEAD` drift never changes a pin, generated
catalog, or support claim.

### Optional local corpus audit

The stdlib-only `tools/corpus_audit.py` driver can audit external filter-list
corpora without making them Cargo inputs. It uses the public parser, generator,
and validator APIs through a separate local Rust worker under
`tools/corpus-audit-worker/`. Normal Cargo builds, tests, and package contents
do not build that worker or require any corpus checkout.

The four optional roots can be passed explicitly or supplied with these
environment variables:

```sh
python3 tools/corpus_audit.py audit \
  --adguard-filters-root /path/to/AdguardFilters \
  --uassets-root /path/to/uAssets \
  --easylist-root /path/to/easylist \
  --brave-lists-root /path/to/brave-adblock-lists
```

- `ADBLOCK_AST_ADGUARD_FILTERS_ROOT`
- `ADBLOCK_AST_UASSETS_ROOT`
- `ADBLOCK_AST_EASYLIST_ROOT`
- `ADBLOCK_AST_BRAVE_LISTS_ROOT`

Absent roots are reported as `unavailable`; they are not converted into a
passing parser or corpus result. Every available root must be a clean,
top-level Git worktree. The driver reads selected tracked files one at a time
and caps selected files, bytes, lines, traversal work, worker time, and the
serialized JSON report. File, byte, line, and traversal defaults apply per
validated source; effective report quotas are those values multiplied by the
manifest source count and are enforced globally so one corpus cannot exhaust
another corpus's configured allowance. Reports contain repository identity, exact `HEAD`,
relative selected paths, parser mode, aggregate diagnostic kinds and counts,
line endings, panic counts, and round-trip status. They never contain rule text,
raw AST data, or raw worker stderr. Aggregate parse/generate/validate evidence
is not engine matching, static product support, rule installation, or browser
execution evidence.

`tools/corpus-sources.toml` intentionally does not assign normative pins to the
moving filter corpora. A local manifest can add a 40-character `pin` to compare
the configured selected paths at that commit with the clean checkout `HEAD`:

```sh
python3 tools/corpus_audit.py drift --manifest path/to/corpus-sources.toml \
  --root adguard-filters=/path/to/AdguardFilters
```

Drift inspection uses read-only `git rev-parse`, `git cat-file`, and `git diff`
operations. It does not fetch, check out, reset, or otherwise mutate the corpus
repository. Optional custom manifests remain outside the Cargo package.

Regex conformance has a separate, behavior-only source admission in
`tools/regex-oracle-sources.toml`. Its GPL-3.0 and MPL-2.0 sources admit no
implementation, CoreLibrary, or compatibility-data copying. Exact selected
license, manifest, and code-entry blobs are recorded for:

- `ADBLOCK_AST_UBO_ROOT`
- `ADBLOCK_AST_UBOL_ROOT`
- `ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT`
- `ADBLOCK_AST_URLFILTER_ROOT`
- `ADBLOCK_AST_SAFARI_CONVERTER_ROOT`
- `ADBLOCK_AST_ABP_EXTENSIONS_ROOT`
- `ADBLOCK_AST_ABP2DNR_ROOT`
- `ADBLOCK_AST_BRAVE_CORE_ROOT`
- `ADBLOCK_AST_ADBLOCK_RUST_ROOT`
- `ADBLOCK_AST_ADBLOCK_RESOURCES_ROOT`
- `ADBLOCK_AST_FIREFOX_ROOT`
- `ADBLOCK_AST_WBLOCK_ROOT`

Checkouts must be outside the project, clean, and at the pinned HEAD; required
submodule checkouts and their exact Gitlink commits are verified without
downloading. A missing root or adapter is **unavailable** local tooling, not an
engine outcome. An adapter response with `accepted: false` is a stage-specific
**unsupported** observation and may carry a bounded `reason`.

`$reason` remains an explicit deferral. The parser and some exact consumer
stage catalogs can retain or recognize its spelling, but no generic value
semantic, cross-product compatibility, semantic validation, or conversion
contract is admitted. MV3 regex-bearing `$removeparam` remains unsupported for
AdGuard, uBOL, and ABP. wBlock's Safari-extension descriptor is a separate
non-MV3 source/Rust/opaque pipeline with an observed DNR drop. The Safari
converter adapter targets Safari 26, alongside its exact source and Swift
runtime pin; that adapter option is not evidence of a host Safari/WebKit
installation or application result.

Document exact modifier stage families rather than a single "effective"
consumer capability:

| Consumer/lane | Required ordered stages |
| --- | --- |
| uBlock Origin MV2, Brave, Firefox | `Source`, then `Mv2` |
| uBlock Origin Lite MV3 | `Source`, then `Dnr` |
| wBlock native content blocker and ordinary Safari-extension network modifiers | `Source`, then `WebKit` |
| wBlock Safari-extension `redirect`, `removeparam`, and `uritransform` | `Source`, then `SafariDnr` |

These are reviewed static spelling/delivery facts. `Mv2`, DNR, WebKit,
headless-adapter, simulator, and source outcomes do not execute Chromium,
Gecko, Safari, Firefox, Brave, `WKContentRuleListStore`, or any other installed
browser/platform.

Use the strict local commands:

```sh
python3 tools/reference_check.py check-oracle-sources
python3 tools/reference_check.py check-oracle-adapters \
  --manifest tools/regex-oracle-sources.toml \
  --adapters-dir tools/regex-oracle-adapters
python3 tools/reference_check.py verify-oracle-sources
python3 tools/reference_check.py check-oracle-workflow
bash tools/run-with-regex-oracles.sh <optional-debug-command>
python3 -m unittest discover -s tools/tests -p "test_*.py"
python3 -m unittest discover -s tools/tests \
  -p "test_documentation_consistency.py"
```

The last selector is the focused documentation/oracle-path consistency check;
the complete discovery command remains the tool-suite gate.

Extended-CSS behavior-only evidence uses the separate
`tools/extended-css-oracle-sources.toml` contract. Set only the explicitly
named roots from that manifest and run:

```sh
python3 tools/reference_check.py check-oracle-sources \
  --manifest tools/extended-css-oracle-sources.toml
python3 tools/reference_check.py check-oracle-adapters \
  --manifest tools/extended-css-oracle-sources.toml \
  --adapters-dir tools/extended-css-oracle-adapters
python3 tools/reference_check.py verify-oracle-sources \
  --manifest tools/extended-css-oracle-sources.toml
python3 tools/extended_css_reference.py check-workflow \
  --manifest tools/extended-css-oracle-sources.toml \
  --workflow .github/workflows/extended-css-oracle-conformance.yml
python3 tools/extended_css_oracle.py \
  --fixtures tools/fixtures/extended-css-oracles.jsonl \
  --adapter fixture-self=tools/tests/fakes/extended_css_oracle_adapter.py
tools/run-with-extended-css-oracles.sh <optional-debug-command>
```

For a verified AdGuard source root, the first focused corpus is:

```sh
ADBLOCK_AST_EXTCSS_ADGUARD_ROOT=/outside/ExtendedCss \
python3 tools/extended_css_oracle.py \
  --fixtures tools/fixtures/extended-css-oracles-adguard.jsonl \
  --adapter adguard-extended-css=tools/extended-css-oracle-adapters/adguard.mjs
```

uBO/uBOL observations use distinct roots and adapters:

```sh
ADBLOCK_AST_EXTCSS_UBO_ROOT=/outside/uBlock \
ADBLOCK_AST_EXTCSS_UBOL_ROOT=/outside/uBOL-home \
python3 tools/extended_css_oracle.py \
  --fixtures tools/fixtures/extended-css-oracles-ubo.jsonl \
  --adapter ubo-extended-css=tools/extended-css-oracle-adapters/ubo.mjs \
  --adapter ubol-extended-css=tools/extended-css-oracle-adapters/ubol.mjs
```

ABP and Brave use separate pinned roots:

```sh
ADBLOCK_AST_EXTCSS_ABP_ROOT=/outside/extensions \
ADBLOCK_AST_EXTCSS_BRAVE_CORE_ROOT=/outside/brave-core \
ADBLOCK_AST_EXTCSS_BRAVE_ROOT=/outside/adblock-rust \
python3 tools/extended_css_oracle.py \
  --fixtures tools/fixtures/extended-css-oracles-abp-brave.jsonl \
  --adapter abp-extended-css=tools/extended-css-oracle-adapters/abp.mjs \
  --adapter brave-extended-css=tools/extended-css-oracle-adapters/brave.py
```

The Brave adapter first verifies that Brave Core's exact vendored `adblock`
0.14.0 manifest and selected code blobs match the paired `adblock-rust` commit,
then builds a temporary helper under `RUNNER_TEMP`; it never writes the Cargo
manifest or worker into an admitted checkout. The GitLab ABP
source remains an exact clean, shallow-free checkout moved into `RUNNER_TEMP`
before its path variable is exposed. ABP's `recognize` stage observes only
`Filter.fromText` admission; `parse`, `normalize`, and `analyze` separately
observe `ElemHideEmulation.parseSelector`. A derived operator list is not a
canonical ABP selector serialization.

wBlock and Safari require their independently pinned runtimes:

```sh
ADBLOCK_AST_EXTCSS_WBLOCK_ROOT=/outside/wBlock \
ADBLOCK_AST_EXTCSS_SAFARI_ROOT=/outside/SafariConverterLib \
python3 tools/extended_css_oracle.py \
  --fixtures tools/fixtures/extended-css-oracles-wblock-safari.jsonl \
  --adapter wblock-extended-css=tools/extended-css-oracle-adapters/wblock.py \
  --adapter safari-extended-css=tools/extended-css-oracle-adapters/safari.py
```

The wBlock adapter builds outside its checkout. The Safari adapter requires
Swift 6.4.3 and records advanced-rule text; it does not claim WebKit
compilation, browser installation, or DOM execution.

Normalize multiple product reports into one matrix only after every selected
oracle run succeeds:

```sh
python3 tools/extended_css_matrix.py \
  --report /runner-temp/extended-css-oracle-adguard.jsonl \
  --report /runner-temp/extended-css-oracle-ubo.jsonl \
  --output /runner-temp/extended-css-matrix.json
```

The matrix checker rejects duplicate adapter/case IDs, mismatched expected and
actual observations, extra report fields, and unbounded files. It never
packages source checkouts or raw adapter stderr.

The extended-CSS workflow materializes source only through exact pinned
`actions/checkout` steps, moves each checkout into `RUNNER_TEMP`, and passes
paths only through the manifest-declared environment variable. Normal builds
and tests must pass with every such variable unset. This contract admits
parse/normalization/analysis observations only; browser execution and
compatibility data copying remain separate decisions.

The stdlib-only `tools/regex_oracle.py` protocol consumes bounded UTF-8 JSONL.
Every fixture has exactly `schema`, `id`, `case`, `adapter`, `stage`, `context`,
`input`, `subjects`, `options`, and `expected`. Stage is `recognize`, `compile`,
`translate`, or `match`; only `match` accepts a non-empty subject array and
expects a Boolean `matches` array. Other stages expect `accepted` and, when
false, `reason`. A successful exact Brave `translate` observation may include
one sanitized rule with complete `action`, `url_filter`, `load_type`, and
`resource_type` fields; unexpected rules or fields are protocol errors.
Fixture expectations are adapter-specific protocol results, not universal
engine outcomes. Requests remove `schema`, `case`, and `expected` and add
`v:1`; responses are one JSON line containing `v`, `id`, and `observation`.

Run both source contracts through `check-repository` and `check-package`; they
do not require oracle roots. `regex-oracle-conformance.yml` has a bounded pull-request smoke job and a
scheduled/manual full job. Both isolate exact GitHub and GitLab checkouts in
runner temporary storage when product roots are needed, materialize only
manifest-declared submodules, and preserve the admitted product-specific
stage boundaries. Browser-only DNR validation and application remain
unavailable rather than being inferred from Node.js conversion. Pull-request
path contracts must include every maintained oracle document, including
`docs/reference-audit.md`.

The uBO corpus separates the headless engine boundaries:

- `ubo` observes the pinned MV2 `AstFilterParser`, `FilterCompiler`,
  `StaticNetFilteringEngine`, stock DNR converter, and source-provided
  replacement parser.
- `ubol` observes the pinned uBOL parser, JavaScript compilation, custom
  filter conversion, and the embedded pinned uBO stock converter.
- Browser `isRegexSupported()`, dynamic-rule installation, and request
  application are unavailable in these headless adapters; no Node outcome is
  promoted to Chromium, Firefox, Safari, or WebKit evidence.

The runner permits non-executable original `.py` and `.mjs` entries through the
selected Python or `node` interpreter without invoking a shell. Product adapters
are run only with the manifest roots and exact runtime configured:

```sh
ADBLOCK_AST_UBO_ROOT=/path/to/uBlock \
ADBLOCK_AST_UBOL_ROOT=/path/to/uBOL-home \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-ubo.jsonl \
  --adapter ubo=tools/regex-oracle-adapters/ubo.mjs \
  --adapter ubol=tools/regex-oracle-adapters/ubol.mjs
```

The AdGuard layer records separate engine boundaries. `tsurlfilter` uses the
source-built JavaScript package for parser/compiler/request, domain, header, and
replacement observations, and installs the same source build's re2-wasm node
validator for DNR conversion. `urlfilter` builds a temporary original Go worker
against the pinned module and observes only Go `regexp`/rule matching.
`safari-converter` links a temporary original Swift worker against the pinned
`ContentBlockerConverter` target. The exact runtime pins are Node.js 26.14.0,
Go 1.26.5, and Swift 6.4.3.

An accepted Safari conversion proves only that pinned converter output. It
does not prove a Safari/WebKit version, `WKContentRuleListStore` compilation,
or request application. Likewise, re2-wasm DNR validation is not a Chromium,
Safari, or CoreLib execution result. The normal source verifier, package
check, and Rust gate remain root-free.

```sh
ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT=/path/to/tsurlfilter \
ADBLOCK_AST_URLFILTER_ROOT=/path/to/urlfilter \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-adguard.jsonl \
  --startup-timeout 180 --case-timeout 10 \
  --adapter tsurlfilter=tools/regex-oracle-adapters/tsurlfilter.mjs \
  --adapter urlfilter=tools/regex-oracle-adapters/urlfilter.py

ADBLOCK_AST_SAFARI_CONVERTER_ROOT=/path/to/SafariConverterLib \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-safari.jsonl \
  --startup-timeout 600 --case-timeout 30 \
  --adapter safari-converter=tools/regex-oracle-adapters/safari_converter.py
```

The ABP layer is pinned to Node.js 24.24.0 because the native abp2dnr binding
is linked for that runtime. `abp-extensions` observes the current Eyeo
JavaScript parser/compiler, its MV2 `Filter.matches()` path, and the converter
joined to the pinned native `isRegexSupported` binding. `abp2dnr` exposes only
the native Chromium-RE2 compile boundary. Fixtures therefore distinguish
JavaScript-valid but RE2-invalid expressions and the incompatible JS/RE2
named-group spellings.

Chrome, Edge, and Opera MV3 share this Chromium conversion evidence; there is no
separate `BROWSER=opera` ABP runner. Firefox MV2 remains the real Firefox
product, while `abp_ext_firefox_mv3` stays explicitly unavailable in the
platform catalog. The adapter does not install a DNR rule or claim actual
Chromium/Edge/Opera navigation.

```sh
ADBLOCK_AST_ABP_EXTENSIONS_ROOT=/path/to/extensions \
ADBLOCK_AST_ABP2DNR_ROOT=/path/to/abp2dnr \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-abp.jsonl \
  --adapter abp-extensions=tools/regex-oracle-adapters/abp_extensions.mjs \
  --adapter abp2dnr=tools/regex-oracle-adapters/abp2dnr.mjs
```

The wBlock adapter builds the pinned `wbe` CLI with Rust 1.100.1 and uses the
installed WBE CLI for parser stats, Safari lowering, runtime serialization, and
lookup. The pinned Node.js 24.24.0 WebKit simulator consumes WBE's emitted JSON;
it is calibration evidence, not `WKContentRuleListStore` compilation.
`recognize` therefore records structural acceptance separately from a later
`dnr:url-filter`, `dnr:domain`, replacement, or removeparam drop. Cosmetic
domain regexes can instead remain in the Rust runtime and produce an
independent lookup observation.

The simulator and runtime paths do not establish macOS WebKit rule admission or
application. A macOS `WKContentRuleListStore` job remains an optional future
stage and must not be inferred from the Node simulator. Replace/redirect and
procedural JavaScript outcomes likewise remain distinct from native URL
lowering.

```sh
ADBLOCK_AST_WBLOCK_ROOT=/path/to/wBlock \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-wblock.jsonl \
  --startup-timeout 300 --case-timeout 20 \
  --adapter wblock=tools/regex-oracle-adapters/wblock.py
```

Brave is one composite oracle, not three interchangeable engines. The adapter
requires exact Brave Core, its exact vendored adblock-rust 0.14.0 commit, and
`adblock-resources` checkouts. Brave Core's vendored version and selected blobs
must agree with the upstream pin, the resource loader must reproduce
`dist/resources.json`, and native and Apple content-blocking observations
remain separate:

```sh
ADBLOCK_AST_BRAVE_CORE_ROOT=/path/to/brave-core \
ADBLOCK_AST_ADBLOCK_RUST_ROOT=/path/to/adblock-rust-0.14.0 \
ADBLOCK_AST_ADBLOCK_RESOURCES_ROOT=/path/to/adblock-resources \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-brave.jsonl \
  --startup-timeout 300 --case-timeout 20 \
  --adapter brave=tools/regex-oracle-adapters/brave.py
```

Firefox is a separate in-tree fork oracle. The adapter builds the pinned
`etp_engine` with Rust 1.95.0, exercises its preparsed request boundary, and
does not load Brave resources:

```sh
ADBLOCK_AST_FIREFOX_ROOT=/path/to/firefox \
python3 tools/regex_oracle.py run \
  --fixtures tools/fixtures/regex-oracles-firefox.jsonl \
  --startup-timeout 300 --case-timeout 20 \
  --adapter firefox=tools/regex-oracle-adapters/firefox.py
```

### Oracle matrix boundaries

The conformance files intentionally expose differences instead of selecting a
single regex truth:

| Syntax/constraint | JavaScript/MV2-style paths | RE2/DNR or WebKit paths |
| --- | --- | --- |
| `a{,}` | uBO, tsurlfilter, ABP, and Go can observe literal matching | uBO/ABP DNR vary by stage; WBE and Safari native lowering reject/drop as applicable |
| `\q` | current JavaScript paths can treat it as an identity escape | Go, re2-wasm, abp2dnr, Safari, and WBE do not inherit that result |
| lookaround | JavaScript engines execute supported cases | uBO/AdGuard/ABP RE2 and WebKit-oriented paths reject; WBE only rewrites its supported top-level negative-lookahead form |
| named groups | JavaScript angle-bracket spelling and Node duplicate-group rules apply | ABP2DNR/RE2 can instead accept its native `(?P<name>...)` spelling; neither spelling is generalized across products |
| regex domain/header | each adapter records the actual context separately | DNR and WebKit conversion may reject, drop, widen, or lower to a different condition field |

Every runner may write a bounded JSONL report with `--report`. Reports contain
fixture ID, adapter, stage, normalized expected/observed value, and match status;
they omit raw fixtures, options, source paths, and stderr. Pull requests run
root-free tooling smoke checks. Scheduled/manual full jobs retain report
artifacts only on failure.

## Crates.io releases

Development commits always retain version `0.0.0-dev` in both `Cargo.toml` and
`Cargo.lock`, plus literal `publish = false` in `Cargo.toml`. Do not commit a
release version bump or restore release metadata on `main`.

1. Prepare a release PR with exactly one non-empty `## X.Y.Z` or
   `## X.Y.Z-beta.N` section in `CHANGELOG.md`. The section body is used
   verbatim as the GitHub Release notes. Stable versions and beta
   prereleases use unprefixed SemVer tags; `vX.Y.Z`, other prerelease labels,
   and leading-zero components are rejected.
2. Merge the release PR and wait for successful `push` runs on its exact
   `main` commit in Repository checks and Rust toolchains. A designated
   release manager then pushes the protected version tag. GitHub rules block
   updates and deletions of these tags.
3. Review the automatic draft, then publish the immutable GitHub Release.
   Publishing it is the approval for `.github/workflows/publish-crate.yml`.
   For a transient failure, use **Re-run all jobs** so the original tag and
   release metadata are checked again.

Preflight stages the tag version and `publish = ["crates-io"]` only in a
disposable detached worktree. It requires the development metadata on the
tagged commit, confirms the tag's exact-`main` CI results, extracts canonical
notes, runs the locked package tests and package-hygiene check, and records the
archive SHA-256 before draft creation. The publisher independently reproduces
that digest before requesting any crates.io credential. An existing unyanked
version with the same digest is a successful no-op. A yanked version or digest
conflict fails closed.

The `crates-io` GitHub environment is restricted to protected release tags.
The publish job is the only job with `id-token: write`; GitHub Actions exchanges
that identity for a short-lived crates.io token. Do not store a long-lived
crates.io token in repository or environment secrets.

### First publication bootstrap

The first crates.io upload requires a crate owner to bootstrap the crate before
crates.io can trust its GitHub publisher. Use a clean Linux checkout at the
exact protected tag with the canonical `origin` and a current
`origin/main`, then set `version` to the tag name:

```sh
release_tmp="$(mktemp -d)"
python3 -B tools/release_contract.py stage "$version" \
  "$(git rev-parse HEAD)" --local \
  --stage-dir "$release_tmp/stage" \
  --target-dir "$release_tmp/target" \
  --body-output "$release_tmp/notes.md" \
  --digest-output "$release_tmp/package.sha256"
(
  cd "$release_tmp/stage" &&
  cargo publish --dry-run --allow-dirty --locked --registry crates-io \
    --all-features --target-dir "$release_tmp/target"
)
sha256sum "$release_tmp/target/package/adblock-ast-$version.crate"
```

Compare the local digest with both
`"$release_tmp/package.sha256"` and the draft workflow's package digest. Then
run the same `cargo publish` command from the staged worktree without
`--dry-run`, using a short-lived crates.io API token supplied only for that
command. Revoke the token immediately.

In the crate's crates.io Trusted Publishing settings, configure GitHub owner
`FilteringDev`, repository `adblock-ast-rs`, workflow filename
`publish-crate.yml`, and environment `crates-io`. Enable **Trusted Publishing
Only**. Publish the immutable GitHub draft to exercise the idempotent no-op
path for the bootstrapped checksum. The next release is the first OIDC upload.
Remove the staging worktree after the bootstrap:

```sh
git worktree remove --force "$release_tmp/stage"
rm -rf "$release_tmp"
```

## Continuous integration

`check.yml` is the required pull-request gate:

- enforce the maintained-code physical line limit from the checked-in policy;
- verify whitespace, formatting, Clippy, and rustdoc;
- reject release metadata outside a detached release worktree;
- reject vendored reference repositories and package-content leakage;
- build and test all targets and features on Linux x86_64;
- build and test without optional features on Linux x86_64, with no-default
  Clippy and rustdoc covered by the lint job;
- repeat the native build and test matrix on Linux AArch64; and
- require `Cargo.lock` through locked commands.

`toolchains.yml` checks the manifest-declared MSRV and current stable, beta, and
nightly releases. Stable remains blocking. A beta failure on a pull request and
nightly failures are reported without blocking unrelated changes. Moving
toolchains also run weekly.

`release-preflight.yml` validates exact tagged source and required `main` CI,
then creates reproducible package outputs for release callers.
`prepare-release-draft.yml` creates or verifies the matching draft release when
a protected version tag is pushed. `publish-crate.yml` reruns preflight after
release publication, verifies immutable metadata and package identity, obtains
an OIDC token only when needed, and confirms the crates.io checksum.

All third-party workflow actions must be pinned to full commit SHAs. Workflows
use read-only permissions and do not persist checkout credentials.

## Commit messages

Use Conventional Commits in the form `<type>(<scope>): <subject>`. Use `feat`,
`fix`, `chore`, `docs`, `ci`, `refactor`, `test`, or `perf` for the type, an
affected responsibility for the scope, and a short imperative subject.

```text
feat(parser): parse basic network rules
docs(contributing): document round-trip test requirements
```

Keep commit descriptions reproducible with repository-relative paths and exact
commands. Include assistance trailers when an agent or model assisted the work,
using the identity reported by the host.

## License

The project is Apache-2.0 licensed. Contributions are accepted under that
license, including implementations informed by the TypeScript behavior
reference. Do not import code or data whose license is incompatible with
Apache-2.0 without a documented compatibility review.
