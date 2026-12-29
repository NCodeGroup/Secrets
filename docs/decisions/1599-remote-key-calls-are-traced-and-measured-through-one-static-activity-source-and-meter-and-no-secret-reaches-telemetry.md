# 1599. Remote key calls are traced and measured through one static activity source and meter, and no secret reaches telemetry

- **Status:** Accepted (amended by 1604, 1656, 1669, 1744, 1745)
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Supersedes:** project-template ADR-0113, in part: decision 2's meter from `IMeterFactory` and decision 6's test
  through `MetricCollector<T>`, for the key model's remote key calls

## Context

A remote key signs, decrypts and agrees keys by calling its key management service, and `IRemoteKeyResolver` reads a
remote key's public half the same way
([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md),
[ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md)). A host
needs to see each call, its latency and its outcome in its traces and metrics. These forces shape how:

- **A remote key is data.** `ISecretKeyFactory` and the resolver create a remote key from a `RemoteKeyBinding`, and a
  host can build a binding itself. No container creates the key, so the code that calls the service has no service to
  take a meter from.
- **A host subscribes by name.** OpenTelemetry's `AddSource` and `AddMeter`, an `ActivityListener` and a
  `MeterListener` each select a source or a meter by its name.
- **A call handles secrets.** A signing input, a signature, a ciphertext, a plaintext and a shared secret pass through
  the call, and an exception's message can quote a key identifier or a service's answer.
- **A refusal is apart from a failure.** `RemoteKeyRefusedException` is the one refusal signal (ADR-1578 decision 2).

## Decision

**Each call the key model makes to a key management service is one span, one count and one duration, recorded through
one static `ActivitySource` and one static `Meter`, both named `NCode.Secrets`, and tagged only with the provider's
name, the operation, the algorithm, the outcome and, for an outcome other than success, the exception's type.**

1. **Names.** `SecretsTelemetry.ActivitySourceName` and `SecretsTelemetry.MeterName` (`NCode.Secrets`) are public
   constants. The counter is `ncode.secrets.remote_key.calls` (`{call}`), the histogram
   `ncode.secrets.remote_key.call.duration` (`s`, with OpenTelemetry's bucket advice for an outbound call), and the
   span `ncode.secrets.remote_key.call`, of kind `Client`, named after the histogram as project-template ADR-0114
   decision 3 says. The catalog [metrics.md](../metrics.md) lists each with its tags and values.
2. **Calls.** `RemoteKeySigning.SignAsync` records `sign`, `RemoteKeyDecryption.DecryptAsync` records `decrypt`,
   `RemoteKeyDecryption.DeriveSharedSecretAsync` records `derive_shared_secret`, and
   `IRemoteKeyResolver.ReadKeyAsync` records `get_public_key`, from after the check of the binding's row to the checked
   result, through `RemoteKeyOperation.RunAsync`. A row of the wrong kind throws before any call and records nothing. A
   local key makes no call and records nothing.
3. **Outcome.** The outcome is `success`, `refused` for a `RemoteKeyRefusedException`, `canceled` for an
   `OperationCanceledException` once the caller's cancellation token is canceled, and `failure` for any other
   exception, a provider's own timeout included. Every outcome other than `success` also sets `error.type` to the
   exception's full type name and the span's status to `Error`.
4. **No secret reaches telemetry.** The provider's name comes from the binding's reference and the algorithm from its
   row, both bounded by the registered providers and rows. No tag, span name or event carries key material, a key
   identifier, a signing input, a signature, a plaintext, a ciphertext, a shared secret or an exception's message, and
   the span records no exception event.
5. **Static, and tested by listener.** The source and the meter are static, which supersedes project-template
   ADR-0113 decision 2's meter from `IMeterFactory` for these calls. Tests read them with an `ActivityListener` and a
   `MeterListener` filtered to a provider name of their own, instead of `MetricCollector<T>`, which needs a package the
   tests don't reference. The telemetry uses only `System.Diagnostics`.

## Options considered

- **A meter from `IMeterFactory`, passed to each remote key.** Rejected: the factory, the resolver, both remote key
  types and the signing and decryption code would each take it, and a key a host builds from its own binding would
  record nothing.
- **A decorator around each registered provider.** Rejected: it sees no refusal the resolver makes after the call, and
  no call through a provider the catalog doesn't hold.
- **Tagging the key identifier or the exception's message.** Rejected: an identifier is unbounded as a metric
  attribute, and a message can quote what the service returned.
- **One static source and meter, tagged from the binding (chosen).**

## Consequences

- A host adds `NCode.Secrets` to its tracing and metrics pipelines and sees every remote call, refusals apart from
  failures, without an OpenTelemetry package in the library.
- Two hosts in one process share the instruments, so a test filters by a provider name of its own.
- A change to a name, tag or value changes [metrics.md](../metrics.md) and this record's tests in the same pull request.
- Smell: a tag whose value comes from the call's data, or a call to `IRemoteKeyProvider` from a remote key or the
  resolver that no `RemoteKeyOperation` records.

## References

- [ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md) — the
  refusal signal the outcome reads
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) and
  [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — the metrics and
  tracing rules this record follows and, in part, supersedes
- `src/NCode.Secrets/SecretsTelemetry.cs`, `src/NCode.Secrets/RemoteKeys/RemoteKeyTelemetry.cs` and
  `src/NCode.Secrets/RemoteKeys/RemoteKeyOperation.cs`
- [#17](https://github.com/NCodeGroup/Secrets/issues/17), the story
