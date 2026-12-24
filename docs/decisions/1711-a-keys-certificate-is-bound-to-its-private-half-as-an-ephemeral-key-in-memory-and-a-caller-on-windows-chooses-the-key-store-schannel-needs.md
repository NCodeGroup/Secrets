# 1711. A key's certificate is bound to its private half as an ephemeral key in memory, and a caller on Windows chooses the key store SChannel needs

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group

## Context

A TLS client that authenticates with a certificate needs an `X509Certificate2` whose private key the platform's TLS
stack can use. A key of the key model holds its certificate's DER and, apart, its private half protected in memory
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
so a caller has two objects and must join them. NCode.Identity's `ClientCertificateProvider` joins them by exporting
the key into a PKCS#12 file and loading that, which puts the private key in a file outside the key's lifetime and makes
every path delete it (#216). These forces shape a shared member:

- **.NET joins them in memory.** `X509Certificate2.CopyWithPrivateKey` returns a new certificate bound to the given
  RSA, ECDSA, ML-DSA, ML-KEM, SLH-DSA or composite ML-DSA key, refuses a key whose public half isn't the certificate's
  with an `ArgumentException`, and gives the copy an ephemeral key that no file holds. .NET 10's composite ML-DSA
  overload checks the key and then throws `PlatformNotSupportedException` on every platform, and its ML-KEM and SLH-DSA
  overloads bind a key only with OpenSSL: on Windows and macOS they throw `PlatformNotSupportedException`, such as
  "Algorithm 'MLKem' is not supported on this platform.", even where `MLKem.IsSupported` is true
  ([.NET 10's certificate code for Windows](https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificatePal.Windows.PrivateKey.cs)
  and [for Apple platforms](https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/AppleCertificatePal.cs),
  read 2026-12-24).
- **SChannel refuses an ephemeral key.** On Windows, `SslStream` fails with `0x8009030E` ("No credentials are
  available in the security package") for a certificate whose key is ephemeral, a restriction of the operating system
  and not of .NET
  ([SslStream troubleshooting](https://learn.microsoft.com/dotnet/core/extensions/sslstream-troubleshooting), read
  2026-12-24; [dotnet/runtime#114640](https://github.com/dotnet/runtime/issues/114640)). The known workaround exports
  the copy to PKCS#12 and loads it without `X509KeyStorageFlags.EphemeralKeySet`, which writes the key to a key store
  on disk until the certificate is disposed. On Linux, OpenSSL uses the ephemeral key.
- **The key model's helpers live in NCode.Secrets**
  ([ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  decision 2), and a caller that exports a platform object owns and disposes it
  ([ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md)).

## Decision

**`AsymmetricSecretKeyExtensions.ExportCertificateWithPrivateKey()` returns the key's certificate bound to its private
half through `CopyWithPrivateKey`, as an ephemeral key that no file holds; it refuses a key with no private half, with
no certificate or whose certificate holds another public key; and on Windows the caller, not the library, loads it into
the key store SChannel needs.**

1. **The member.** An extension member of NCode.Secrets in `NCode.Secrets.Keys`. It exports the key's family object
   (`ExportRSA`, `ExportECDsa`, `ExportMLDsa`, `ExportMLKem` or `ExportSlhDsa`), copies the certificate with it, and
   disposes the object and the public certificate it loaded. The caller owns and disposes the returned certificate.
2. **What it refuses.** A key whose `HasPrivateKey` is false, a remote key included, a key with no certificate and a
   key whose certificate holds another public key each throw `InvalidOperationException`; a family it doesn't know
   throws `NotSupportedException`, and so does a composite ML-DSA key until .NET binds one. Where the platform can't
   bind the key's family, as Windows and macOS can't bind an ML-KEM or SLH-DSA key, the member lets the
   `PlatformNotSupportedException` of `CopyWithPrivateKey` through.
3. **Ephemeral everywhere.** The member never writes the key to a key store. Its documentation and the site's keys page
   say that SChannel refuses the ephemeral key, so a caller on Windows that presents it over TLS exports the copy to
   PKCS#12, loads it with the storage flags it chooses, and owns that key store's lifetime.
4. **Tests.** Each family the platform has binds and signs, or decapsulates for ML-KEM, and the ML-KEM and SLH-DSA
   tests skip outside Linux where the binding throws `PlatformNotSupportedException`; a loopback `SslStream`
   handshake authenticates a client with the returned certificate where the platform isn't Windows, and is skipped on
   Windows with this record's reason.

## Options considered

- **Re-import on Windows inside the member.** Rejected: the library would write a private key to a key store on disk,
  which the issue's acceptance forbids, and choose the storage flags and the store's cleanup for every caller.
- **Return a PKCS#12 blob for the caller to load.** Rejected: it hands every caller the export and the load, the work
  this member saves, and puts the private key in a byte array the caller must zero.
- **Put the member on `AsymmetricSecretKey`.** Rejected: it composes the key's export with the platform's certificate
  API, which ADR-1603 decision 2 places in NCode.Secrets.

## Consequences

- A TLS client on Linux presents a key's certificate without a temporary file; NCode.Identity's
  `ClientCertificateProvider` can drop its PFX file there.
- A caller on Windows still loads the certificate into a key store, as it did before, but from the member's certificate
  instead of a file the caller writes.
- When Windows accepts an ephemeral key, the Windows note and the test's skip go, and nothing else changes.
- When .NET binds a composite ML-DSA key to a certificate, the member gains its case and the test binds and signs.
- A caller on Windows or macOS can't bind an ML-KEM or SLH-DSA key's certificate until .NET can; when it can, the
  tests' skip goes there, and nothing else changes.

## References

- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's
  seam — where the private half lives
- [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md):
  The key model's helpers live in NCode.Secrets — where the member lives
- [ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md):
  A key holds no platform object between operations, and the caller that exports one owns and disposes it — who
  disposes the certificate
- [SslStream troubleshooting](https://learn.microsoft.com/dotnet/core/extensions/sslstream-troubleshooting) and
  [dotnet/runtime#114640](https://github.com/dotnet/runtime/issues/114640) — SChannel and ephemeral keys
