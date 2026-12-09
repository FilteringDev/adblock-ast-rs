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
