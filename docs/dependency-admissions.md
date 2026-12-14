# Dependency admissions

Dependency admissions are reviewed before a manifest or lockfile change. They
record the smallest feature set needed by the planned API, the effect on
default and no-default builds, and license, MSRV, target, and unsafe-code
boundaries.

## Tokio for the bounded async pipeline

Reviewed 2026-12-09.

- **Decision:** admitted and implemented for the `tokio-pipeline` feature as
  `tokio` 1.54.1, with Cargo semver resolution and the checked-in lockfile as
  the reproducibility boundary.
- **Reason:** the approved pipeline requires `AsyncBufRead` input,
  `AsyncWrite` output, bounded coordination, and CPU work on a Tokio-managed
  blocking pool. The earlier per-line implementation plan was not
  suitable because the accepted contract requires ordered output and aggregate
  byte, task, and in-flight bounds.
- **Release evidence:** crates.io identifies 1.54.1 as a non-yanked release
  published 2026-10-21. Its metadata declares MIT licensing, Rust 1.85, no
  default features, and Tokio Contributors as the package authors. This
  admission does not depend on unreleased Tokio behavior.
- **License:** Tokio's MIT license is compatible with this crate's
  Apache-2.0 license. No Tokio source is vendored into the repository; Cargo
  retains the normal dependency license information.
- **MSRV and targets:** Tokio 1.85 is below the crate's Rust 1.100.1 MSRV.
  The selected features do not admit networking, filesystem, process,
  signal, io-uring, or operating-system-specific pipeline behavior. Linux
  x86_64/AArch64 remain the initial tested targets; target widening still
  requires CI coverage.
- **Maintenance:** Tokio is selected instead of a hand-written runtime or a
  utility-only async layer because it is the runtime required by the public
  API and provides the needed blocking-pool and async I/O contracts as one
  maintained dependency.

### Admitted features

| Tokio feature | Needed capability | Exclusions gained by keeping scope narrow |
| --- | --- | --- |
| `rt-multi-thread` | Scheduler and `spawn_blocking`; implies `rt` | No I/O reactor, networking, process, or timer policy |
| `io-util` | extension traits for `AsyncBufRead`/`AsyncWrite` and `bytes` buffers | No `io-std`, filesystem, or network implementation |
| `sync` | bounded channels, permits, and shutdown coordination | No time-dependent backpressure policy |
| `macros` in development dependencies only | concise Tokio test runtimes | Not present in the runtime dependency feature set |

The runtime dependency keeps `default-features = false`. The crate-level features are:

```toml
default = ["tokio-pipeline"]
tokio-pipeline = ["dep:tokio"]
```

The runtime dependency is:

```toml
tokio = { version = "1.54.1", optional = true, default-features = false, features = [
    "io-util",
    "rt-multi-thread",
    "sync",
] }
```

The test dependency may enable `macros` separately. `full`, `fs`, `net`,
`process`, `signal`, `io-std`, `time`, `test-util`, parking-lot, task dumps,
tracing, and io-uring are not admitted.

### Alternatives

`futures` alone does not supply an async I/O runtime or blocking worker pool.
Alternative runtime crates would change the requested Tokio API and still
require an additional compatibility and maintenance review. Implementing the
runtime, synchronization, and async-I/O machinery in this crate would add
substantial concurrency and platform risk outside the toolkit's purpose.

### Unsafe-code boundary

This crate continues to deny unsafe code in its own Rust code. Tokio's runtime,
buffer, and synchronization internals intentionally contain unsafe code, and
`io-util` admits the `bytes` graph and Tokio's `pin-project-lite` support.
Those dependency internals therefore remain a reviewed trust boundary rather
than becoming an exception to the crate lint. The admission does not enable
unstable Tokio features or third-party process/network drivers.

### Build and lockfile consequences

- The default build admits Tokio and the implemented pipeline's selected
  feature graph.
- `--no-default-features` excludes the optional runtime dependency from the
  library build and leaves the synchronous parser/generator/converter/validator
  APIs available.
- Pipeline source and tests are gated by `tokio-pipeline`; synchronous tests
  remain runnable without constructing a Tokio runtime.
- The implementation adds Tokio, updates `Cargo.lock`, and runs both
  default-feature and no-default-feature locked checks. A dependency delta that
  enables an excluded feature, adds a Git source, or raises the MSRV requires a
  revised admission before merge.

## RustCrypto SHA-1 and SHA-256 for differential updates

Reviewed 2026-12-14.

- **Decision:** admitted `sha1` 0.11.0 and `sha2` 0.11.3 as non-optional
  dependencies with `default-features = false`. The checked-in lockfile is the
  reproducibility boundary and currently resolves their shared support graph
  to `digest` 0.11.3, `crypto-common` 0.2.2, `block-buffer` 0.12.2,
  `hybrid-array` 0.4.16, `typenum` 1.20.1, `cpufeatures` 0.3.2, `cfg-if`
  1.0.5, and target-specific `libc` 0.2.191.
- **Reason:** both algorithms are required by the synchronous differential
  patch core. The two RustCrypto crates share the maintained digest traits,
  buffering, fixed-array, and CPU-dispatch graph rather than admitting two
  independent implementations. One-shot hashing covers exact caller-owned
  byte buffers; no digest state or streaming API is exposed.
- **Smallest supported choice:** `sha1` and `sha2` are the smallest maintained
  pair found that exposes both required standard algorithms from one shared
  graph and declares an MSRV. `sha1_smol` reduces only the SHA-1 branch but
  declares no rust-version, adds a different BSD license boundary, and would
  still require a separate SHA-256 implementation. A hand-written pair would
  duplicate security-sensitive primitives and tests. `ring` admits a much
  broader cryptography, build, C, target, and optional-randomness graph, while
  OpenSSL/native alternatives violate the pure-Rust portability boundary.
- **License:** the direct crates and admitted shared RustCrypto support crates
  are MIT OR Apache-2.0; the target `libc` crate is MIT OR Apache-2.0. This is
  compatible with this crate's Apache-2.0 license.
- **MSRV and targets:** the direct crates declare Rust 1.85 (`sha1`) and 1.88
  (`sha2`), below the crate's Rust 1.100.1 MSRV. The graph remains usable on
  Linux x86_64 and AArch64, with portable software fallback compression plus
  target-specific Rust intrinsic acceleration.
- **Maintenance:** `sha1` 0.11.0 and `sha2` 0.11.3 are current non-yanked
  RustCrypto releases. Future dependency updates still require lockfile,
  MSRV, feature, license, and unsafe-impact review.

### Admitted features

The direct runtime declarations are:

```toml
sha1 = { version = "0.11.0", default-features = false }
sha2 = { version = "0.11.3", default-features = false }
```

Disabling defaults excludes the direct crates' `alloc` and object-identifier
features. Neither `zeroize`, `oid`, nor `alloc` is admitted. The `digest` block
API remains part of the implementation's required minimal graph. No crate
feature switch is added because digest calculation is available in every
build, including `--no-default-features`; Tokio remains independent and
optional.

### Unsafe-code boundary

This crate continues to deny unsafe code. The admitted hash crates contain
reviewed target-intrinsic dispatch and unsafe CPU acceleration code; the shared
`block-buffer`, `hybrid-array`, and target CPU-detection paths also contain
unsafe implementation details. No external C/OpenSSL implementation,
hand-written assembly source, or new `unsafe` use is added by this crate.
These dependency internals remain a trust boundary without changing the
crate-level lint. The direct `default-features = false` configuration does not
enable optional serialization, OID, allocation, or zeroization support.

### Build and lockfile consequences

- Default and `--no-default-features` builds both admit the digest graph
  because digest verification is synchronous core behavior.
- `tokio` remains optional and is unaffected by digest calculation.
- `Cargo.lock` receives a shared ten-package graph with no Git source.
- A feature addition, assembly/C dependency, Git dependency, MSRV increase, or
  alternate implementation requires a revised admission.
