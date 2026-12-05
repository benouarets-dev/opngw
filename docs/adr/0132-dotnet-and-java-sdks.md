# ADR-0132: .NET and Java SDKs

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M23 item "`@opngw/sdk` for Go, then Python, Rust, .NET and Java"; ADR-0083 (bindings
  RPC), ADR-0011 (identity header), ADR-0107 (bucket versions), ADR-0121 (Durable Objects),
  ADR-0124 (local development), ADR-0125 (SQLite sessions), ADR-0126 (Vectorize), ADR-0130
  (browser), ADR-0131 (images); opngw-sdk's `parity.toml` and `docs/contract.md`

## Context

The SDK exists in TypeScript, Go, Python and Rust in one repository (opngw-sdk), released by one
tag, with every feature in every language: `parity.toml` names the file and symbols of each
feature per language and `scripts/parity.py` fails the gate on a missing one. The roadmap adds C#
and Java, the two remaining mainstream server languages. Both must reach the same feature set
(bindings with the proxy's wire behaviour, workflows, invocations, email, Durable Object clients
and classes, the identity verifier, the dev runtime) and stay there, enforced the same way, while
reading like ordinary libraries of their ecosystems rather than ports of the Python package.

## Decision

### Layout and packages

- Both SDKs live in opngw-sdk next to the others: `dotnet/` (a solution) and `java/` (a Maven
  multi-module build). One tag releases every language; versions stay equal to `js/sdk`'s
  (`X.Y.Z` or `X.Y.Z-beta.N`, valid for NuGet's SemVer 2 and Maven alike), checked by the gate.
- The core package has **no third-party runtime dependency** in either language. What needs SQLite
  or a web framework is a package of its own, as Go splits `objects/` and `dev/` into modules and
  Rust uses features:

  | Purpose | .NET (NuGet id, namespace) | Java (Maven coordinates, package) |
  | --- | --- | --- |
  | Bindings, workflows, invocations, email, Durable Object clients, identity | `Opngw.Sdk`, `Opngw.Sdk` | `com.opngw:sdk`, `com.opngw.sdk` (JPMS module `com.opngw.sdk`) |
  | Invocations inside a web framework | `Opngw.Sdk.AspNetCore` (middleware and endpoint mapping) | `com.opngw:sdk-servlet` (Jakarta Servlet 6 filter); the JDK's `HttpServer` handler is in the core |
  | Durable Object classes in a class host (SQLite storage in workerd's layout) | `Opngw.Sdk.Objects` (Microsoft.Data.Sqlite) | `com.opngw:sdk-objects` (sqlite-jdbc) |
  | Dev runtime (local bindings, queues, workflows, cron, the bindings RPC server) | `Opngw.Sdk.Dev` (Microsoft.Data.Sqlite, Kestrel) | `com.opngw:sdk-dev` (sqlite-jdbc, the JDK's `HttpServer`) |

  The dev runtimes keep the same `state.sqlite` schema as the other languages, so state moves
  between them.

### .NET

- **Target framework `net8.0`**, the oldest LTS that applications still run on (out of Microsoft
  support since November 2026, kept as the floor while opngw is 0.x); the assemblies run unchanged
  on .NET 9 and 10. Tests run on `net10.0` (current LTS) and on `net8.0`. C# 12, nullable
  reference types, `TreatWarningsAsErrors`, the SDK's recommended analyzers, `dotnet format
  --verify-no-changes`, NuGet lock files restored in locked mode.
- **Async model:** every operation that crosses the network returns `Task`/`Task<T>` with an
  `Async` suffix and an optional trailing `CancellationToken`; pagination returns
  `IAsyncEnumerable<T>`; no synchronous wrappers (sync over async is an anti-pattern there).
  Bindings are thread-safe and cheap to keep for the process's lifetime.
- **HTTP:** one `HttpClient` per environment over `SocketsHttpHandler` with a bounded pooled
  connection lifetime; `EnvOptions` takes a custom `HttpMessageHandler` (tests, proxies).
- **JSON:** `System.Text.Json`. Integers beyond ±(2^53 − 1) arrive as decimal strings and read
  exactly as `long`/`BigInteger`; rows map to user types through `JsonSerializer` with optional
  `JsonSerializerOptions`.
- **Errors:** `OpngwException` (code, HTTP status, binding) with one subclass per RPC category
  (`BindingNotFoundException`, `RateLimitedException` with `RetryAfter`, …), as Python's
  hierarchy.
- **Identity:** .NET has no Ed25519 API, so the verifier carries a managed RFC 8032 verification
  (public inputs only, no secret material, so constant time is not required), checked against the
  shared vectors in `testdata/identity.json`.

### Java

- **Java 21 LTS** (`--release 21`), Maven 3.9 with every plugin pinned; `-Xlint:all -Werror`;
  Spotless with google-java-format for formatting; JUnit Jupiter for tests.
- **Concurrency model: blocking calls, built for virtual threads.** Java 21's virtual threads make
  plain blocking code scale, so the API returns values instead of `CompletableFuture`s, like
  Go's: `java.net.http.HttpClient.send`, no `synchronized` around I/O (locks are
  `ReentrantLock`, so virtual threads never pin), every binding thread-safe. Pagination returns
  `Iterable`/`Stream`. Callers who want futures wrap a call with
  `CompletableFuture.supplyAsync(…, Executors.newVirtualThreadPerTaskExecutor())`.
- **JSON:** a small JSON reader and writer of the SDK's own (`com.opngw.sdk.json`), so the core
  has no dependency to clash with an application's Jackson or Gson. Numbers keep their exact text
  (`BigInteger`/`BigDecimal` on demand); rows map to Java records by their components.
- **Errors:** unchecked `OpngwException` with one subclass per RPC category, as in .NET.
- **Identity:** the JDK's own Ed25519 (`Signature.getInstance("Ed25519")`, the raw key wrapped in
  its X.509 SubjectPublicKeyInfo).

### Parity and tests

- `parity.toml` gets the languages `cs` and `java`; `scripts/parity.py` finds C# types and members
  (`class`/`record`/`struct`/`interface`/`enum`, methods, properties, constants) under `dotnet/src`
  and Java ones under `java/*/src/main/java`, and treats every public top-level type of the
  packages as public API that must be in a feature or in the coverage ignore list, exactly like
  the other four. Isolate-only features (`workerd-objects-postgres`, `durable-object-classes`)
  are `na`, as for Go, Python and Rust.
- While the two SDKs are being built, their missing features are gaps with a `known` reason
  listed under `[known]`, so every intermediate commit passes the strict gate without
  `OPNGW_PARITY_LENIENT`; the reason is removed when the last feature lands.
- Unit tests run against in-process fake proxies (as the other languages do); the **contract
  tests** of both run against opngw-agent's bindings RPC test server when
  `OPNGW_SDK_TEST_RPC_URL` is set, from `scripts/check.sh` and `scripts/contract-tests.sh`.
- `scripts/check.sh` uses `dotnet`, `java` and `mvn` from `PATH` when present, otherwise the pinned
  containers `mcr.microsoft.com/dotnet/sdk` (10.0 and 8.0) and `maven` (3.9 on Eclipse Temurin
  21), with package caches outside the repository. It checks formatting, analyzers, tests, the
  version and license, and the contents of the packages (`dotnet pack`, `mvn verify` with source
  and Javadoc jars), so publishing later needs no change to the build.

### Publishing

Not now. NuGet.org and Maven Central accounts, signing (NuGet author signing, Maven Central's GPG)
and the release workflow's upload steps follow in a later change; until then the packages are
built and checked but not uploaded.

## Consequences

- Six languages per feature: every new SDK feature costs two more implementations and the gate
  refuses one that skips them. The fixed wire contract (`docs/contract.md`) and the contract
  tests keep the cost to translation rather than design.
- Core packages without dependencies install anywhere; SQLite comes only with the class host and
  the dev runtime, which applications use in development and in class hosts.
- Java callers on platform threads get blocking calls; that is the price of one simple API, and
  virtual threads remove it.
- The .NET floor `net8.0` keeps applications that have not moved to .NET 10 working; it rises
  when opngw leaves 0.x.
