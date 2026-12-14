# 1654. Every package but the Google Cloud KMS provider is trim and AOT compatible, and configuration binds through the source generator

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

An application that publishes with `PublishTrimmed` or `PublishAot` gets a warning for each call the trimmer or the
AOT compiler can't prove safe, and a warning fails a build where warnings are errors, as in every project here
([project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md)). These facts shape which
packages can claim compatibility, and how:

- **The property.** `IsAotCompatible` set to `true` sets `IsTrimmable` and turns on the trim, single-file and AOT
  analyzers (read 2026-12-13 with `dotnet msbuild -getProperty` on the packages). Publishing with native AOT needs a
  platform C/C++ toolchain: Visual Studio's Desktop development with C++ workload on Windows, clang on Linux
  (Microsoft Learn, Native AOT deployment overview, read 2026-12-13).
- **What the analyzers see.** They judge a package's own code and the annotations of what it calls. `BindStrictly`,
  the strict binding of NCode.Registration at the version `Directory.Packages.props` pins, calls the reflection-based
  `ConfigurationBinder.Bind` and carries no annotation, so the packages build with the analyzers on and no warning,
  while a native AOT publish of an application that calls `AddConfiguredSecretKeys` fails with `IL2104` and `IL3053`
  for `NCode.Registration` (read 2026-12-13 by publishing such an application on `win-x64`).
- **The binding generator.** `EnableConfigurationBindingGenerator` turns on the configuration binding source
  generator, which intercepts the `ConfigurationBinder.Bind` calls of the project that compiles them, and no other
  assembly's, and honors `BinderOptions.ErrorOnUnknownConfiguration` (its output for `NCode.Secrets`, read
  2026-12-13).
- **The service SDKs.** A native AOT publish of an application that registers the AWS KMS provider or the Azure Key
  Vault provider reports no warning from their SDKs; one that registers the Google Cloud KMS provider reports trim
  and AOT warnings from `Google.Api.Gax.Grpc`, `Google.Apis`, `Newtonsoft.Json`, `Google.Protobuf` and
  `System.Management`, which no change to the provider's own code removes (read 2026-12-13 by publishing each on
  `win-x64`, with the SDK versions `Directory.Packages.props` pins).
- **The same choice elsewhere.** [NCodeGroup/Jose ADR-1647][jose-1647] has every shipping package of NCode.Jose set
  `IsAotCompatible` unless its readme says why not, fixes every finding in code, and proves it with a smoke
  application published with `PublishAot`. [NCodeGroup/Registration ADR-1014][registration-1014] annotates
  `BindStrictly` as requiring unreferenced and dynamic code, and has an application that publishes with native AOT
  bind through the generator in its own code.

## Decision

**`NCode.Secrets.Abstractions`, `NCode.Secrets`, `NCode.Secrets.AwsKms` and `NCode.Secrets.AzureKeyVault` set
`IsAotCompatible`; every package binds its configuration through the source generator in its own code;
`NCode.Secrets.GoogleCloudKms` runs the analyzers but claims neither property, and says why; and a smoke application
published with `PublishAot` proves it in CI.**

1. **The property.** The four packages set `IsAotCompatible` to `true` in their project files. A finding is fixed in
   code, never suppressed: no package holds an `UnconditionalSuppressMessage`, a `#pragma warning disable` of an `IL`
   warning or an `IL` code in `NoWarn`. A finding no fix removes is annotated with `RequiresUnreferencedCode` or
   `RequiresDynamicCode` and its reason. The analyzers every project carries report each finding
   ([ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)).
2. **Strict binding without reflection.** Every package that binds configuration sets
   `EnableConfigurationBindingGenerator` and calls `ConfigurationBinder.Bind` itself, on its own options type, with
   `ErrorOnUnknownConfiguration`, and rethrows a failure as an `InvalidOperationException` whose message starts with
   `The configuration section '<path>' does not match <type>:`, as strict binding does
   ([ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)
   decision 2,
   [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)).
   No package under `src/` calls `BindStrictly`.
3. **The Google Cloud KMS provider.** `NCode.Secrets.GoogleCloudKms` sets `EnableTrimAnalyzer`,
   `EnableSingleFileAnalyzer` and `EnableAotAnalyzer`, so its own code meets decisions 1 and 2, and sets neither
   `IsTrimmable` nor `IsAotCompatible`, since its SDK warns. Its readme's `## Trimming and Native AOT` section and the
   site's Google Cloud KMS guide say so. It sets `IsAotCompatible` once its SDK publishes without a warning.
4. **A new package** sets `IsAotCompatible` in the story that creates it, or says in its readme's
   `## Trimming and Native AOT` section which dependency or API needs reflection or dynamic code, and why.
5. **The proof.** `tests/NCode.Secrets.AotSmoke`, published with `PublishAot`, generates a P-256 key and signs and
   verifies with it, protects and unprotects material, loads a symmetric key from configuration, and resolves the AWS
   KMS and Azure Key Vault providers. `build/Test-AotSmoke.ps1` publishes it, every warning an error, runs it and
   checks its exit code and output; CI's `build-and-test` job runs the script after the gate, on a runner with clang,
   and `build/gate.ps1` runs its offline test, `build/Test-AotSmokeExit.ps1`.

## Options considered

- **(a) Keep `BindStrictly` and suppress its warnings.** Rejected: a suppression hides the finding, and a trimmed
  application can still lose a member the binder reads.
- **(b) Annotate `AddConfiguredSecretKeys` and the providers' registrations with `RequiresUnreferencedCode`.**
  Rejected: every application that loads keys from configuration or registers a provider would warn, and a native
  AOT application couldn't use them.
- **(c) One public strict-binding helper that every package calls.** Rejected: the generator binds only in the project
  that calls the binder, so a helper in one package can't bind another package's options without reflection.
- **(d) `IsAotCompatible` on the Google Cloud KMS provider too.** Rejected: its SDK warns, so the property would
  promise what an application's publish refutes.
- **(e) Four packages compatible, the binding generated in each, the Google Cloud KMS provider analyzed but not
  claimed, and a smoke application as the proof (chosen).**

## Consequences

- A trimmed or native AOT application uses `NCode.Secrets`, its contracts and the AWS KMS and Azure Key Vault
  providers, the keys it lists in configuration included, without a warning from them.
- An application that registers the Google Cloud KMS provider gets its SDK's warnings when it trims.
- Each package that binds configuration holds a binding method of its own, since the generated code belongs to the
  project that calls the binder.
- Smell: a call to `BindStrictly` under `src/`, a suppression of an `IL` warning, or a package under `src/` without
  `IsAotCompatible` whose readme doesn't say why.

## References

- `src/NCode.Secrets/Configuration/ConfiguredSecretKeyDataSource.cs` and each provider's
  `Options/<Provider>RemoteKeyProviderOptionsBinder.cs`: the generated bindings
- `tests/NCode.Secrets.AotSmoke/`, `build/Test-AotSmoke.ps1` and `build/Test-AotSmokeExit.ps1`: the proof
- [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md):
  the analyzers and build guards every project carries
- [NCodeGroup/Jose ADR-1647][jose-1647] and [NCodeGroup/Registration ADR-1014][registration-1014]
- [Native AOT deployment overview](https://learn.microsoft.com/dotnet/core/deploying/native-aot/), Microsoft Learn,
  read 2026-12-13
- [#103](https://github.com/NCodeGroup/Secrets/issues/103) (this decision)

[jose-1647]: https://github.com/NCodeGroup/Jose/blob/v0.26.0/docs/decisions/1647-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md
[registration-1014]: https://github.com/NCodeGroup/Registration/blob/v0.6.0/docs/decisions/1014-the-package-is-aot-compatible-and-only-its-strict-binding-members-require-unreferenced-and-dynamic-code.md
