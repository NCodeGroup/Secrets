# NCode.Secrets Metrics and Traces

This catalog is the contract for every metric and span NCode.Secrets defines. Dashboards and alerts are built
against it, so a change that adds, renames or removes a meter, an instrument, an attribute, an attribute value, an
activity source or a span updates this file in the same pull request. The reasons behind the rules are in
[ADR-0113](decisions/project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) and
[ADR-0114](decisions/project-template/0114-one-activity-source-named-like-its-meter.md).

## What Belongs Here

- Every meter and instrument the project's code creates, with its unit and attributes.
- Every attribute the project adds to a built-in instrument, such as the request instrument
  `http.server.request.duration` through `IHttpMetricsTagsFeature`.
- Every activity source and span the project's code starts.

Built-in instruments and spans of .NET and ASP.NET Core are not listed unless the project enriches them.

## Naming Rules

- A meter and an activity source are named after the project that owns them, as public constants sharing one root
  (`Product.Area`), so a host subscribes to all of them with one wildcard (`Product.*`).
- An instrument is named `{product}.{area}.{name}` in lowercase dotted form; an attribute that the OpenTelemetry
  semantic conventions define keeps its standard name (`error.type`, `http.route`).
- Units are UCUM: a duration is a histogram in seconds (`s`), and a count uses an annotation (`{request}`, `{item}`).
- A span is named after the duration histogram it mirrors, without the `.duration` suffix, and carries the same
  attributes.
- Every attribute value comes from a vocabulary the project defines; a value from a request that is not a known member
  is recorded as `_OTHER`. No attribute carries an identifier of a user, customer or resource, a remote address, or a
  secret.

## Meters and Instruments

One row per instrument; an empty table means NCode.Secrets defines none.

| Name | Type | Unit | Attributes and their values | Owner |
| --- | --- | --- | --- | --- |
| `ncode.secrets.remote_key.calls` | Counter | `{call}` | The [remote key call attributes](#remote-key-call-attributes) | `NCode.Secrets`, meter `NCode.Secrets` |
| `ncode.secrets.remote_key.call.duration` | Histogram | `s` | The [remote key call attributes](#remote-key-call-attributes); bucket advice from 0.005 s to 10 s | `NCode.Secrets`, meter `NCode.Secrets` |

## Activity Sources and Spans

One row per span; an empty table means NCode.Secrets starts none.

| Activity source | Span | Mirrors histogram | Attributes and their values | Owner |
| --- | --- | --- | --- | --- |
| `NCode.Secrets` | `ncode.secrets.remote_key.call`, of kind `Client`, with the status `Error` when the outcome is not `success` | `ncode.secrets.remote_key.call.duration` | The [remote key call attributes](#remote-key-call-attributes) | `NCode.Secrets` |

## Remote Key Call Attributes

Each call that a remote key or `IRemoteKeyResolver` makes to a key management service carries these attributes on its
count, its duration and its span, and no other. The catalog records the four operations of `IRemoteKeyManager`, which
creates, destroys and retags a key and lists keys, through a manager that `TryGet<IRemoteKeyManager>` on
`IRemoteKeyServiceCatalog` returns or a `RemoteKeyResolution` holds, and the two of `IRemoteKeyWrapper`, which wrap and
unwrap a key, through a wrapper that `TryGet<IRemoteKeyWrapper>` returns, as it records the declared operations of a
contract a package registers; the key model records the other five, which read a public key, sign, decrypt, agree keys
and decapsulate. A listing is one call, from the request for its first listing to its end, whatever pages it reads
([ADR-1599](decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md),
[ADR-1745](decisions/1745-a-key-is-wrapped-under-a-services-key-through-a-contract-of-its-own-that-says-whether-it-binds-a-context.md),
[ADR-1656](decisions/1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md),
[ADR-1669](decisions/1669-the-provider-catalogs-providers-record-each-key-listing-as-one-call-without-an-algorithm.md)):

| Attribute | Values |
| --- | --- |
| `ncode.secrets.remote_key.provider` | The name of the registered provider that the key's binding names, or that creates, destroys, retags or lists the keys, such as `aws-kms`, `azure-key-vault`, `google-cloud-kms` or `key-ring` |
| `ncode.secrets.remote_key.operation` | `sign`, `decrypt`, `derive_shared_secret`, `decapsulate`, `get_public_key`, `create_key`, `destroy_key`, `retag_key`, `list_keys`, `wrap_key` or `unwrap_key` |
| `ncode.secrets.remote_key.algorithm` | The algorithm of the binding's row or, for `create_key`, of the row of the key it creates, such as `RS256`, `ES256`, `RSA-OAEP-256` or `ECDH-ES`; absent for `destroy_key` and `retag_key`, which name the key by its identifier alone, for `list_keys`, whose keys have rows of their own, and for `wrap_key` and `unwrap_key`, which have no row |
| `ncode.secrets.remote_key.outcome` | `success`; `refused` for a `RemoteKeyRefusedException`; `canceled` for an `OperationCanceledException` once the caller's cancellation token is canceled; `failure` for any other exception, a provider's own timeout included |
| `error.type` | The exception's full type name, such as `System.IO.IOException`, when the outcome is not `success` |

No attribute, span name or event carries key material, a key identifier, a deployment, a signing input, a signature, a
plaintext, a ciphertext, a shared secret, a wrapped key's label or context, or an exception's message. A host subscribes
with `AddSource("NCode.Secrets")` and `AddMeter("NCode.Secrets")` in OpenTelemetry, or with an `ActivityListener` and a
`MeterListener`.
