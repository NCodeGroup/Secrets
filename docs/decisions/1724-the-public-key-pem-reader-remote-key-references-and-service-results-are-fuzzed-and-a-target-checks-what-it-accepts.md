# 1724. The public key PEM reader, remote key references and service results are fuzzed, and a target checks what it accepts

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** NCode Group
- **Amends:** 1667

## Context

[ADR-1667](1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
fuzzes each import of key material, and fails an input only when the import throws an exception its documentation
doesn't name, hangs or allocates without bound. Three more entry points read what a host doesn't control:
`PublicKeyPem.ReadSubjectPublicKeyInfo`, which reads the `PUBLIC KEY` PEM a key management service returns, in two
overloads; `RemoteKeyReference.TryParse`, which reads the reference configuration and stored keys carry, whose provider
name picks the provider that receives the key's identifier; and a remote key's checks on what a service returns for a
signature, a decryption or a decapsulation, which
[ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
has it make locally. An entry point can also accept an input and return a wrong answer, which no exception shows. And
OpenSSF Scorecard's Fuzzing check finds property tests by their `using FsCheck`, as
[project-template ADR-0911](project-template/0911-property-tests-use-the-fscheck-package-for-the-projects-xunit-version.md)
records in having property tests use FsCheck, which only `tests/NCode.Secrets.Tests` holds.

## Decision

**The fuzz harness also fuzzes those three entry points, each target checks what its entry point returns for an input
it accepts, and their test projects hold FsCheck property tests of the same rules.**

1. **The targets.** `public-key-pem` reads the input through both overloads of the PEM reader; `remote-reference`
   parses it as a reference; `remote-result` answers a remote key's ECDSA P-256 signature, RSA decryption and ML-KEM
   decapsulation with the result and reported length the input holds, through a provider that reaches no service. The
   seeds are generated as ADR-1667 decision 4 says, and each target has a row in the workflow's matrix.
2. **A broken rule is a finding.** A target throws `FuzzInvariantException`, which no target ignores, when both PEM
   overloads don't read the same bytes or both refuse; when a reference `TryParse` accepts doesn't write the text back
   or has an invalid provider name, or one it refuses isn't the default; or when a remote key's operation returns a
   length outside its buffer, or other than 64 bytes for the signature or 32 for the shared secret. `remote-result`
   ignores the `CryptographicException` and `IOException` that `IRemoteKeyProvider` documents for a refused result.
3. **Property tests.** `tests/NCode.Secrets.Abstractions.Tests` holds FsCheck property tests of
   `RemoteKeyReference.TryParse`, and `tests/NCode.Secrets.KeyRing.Tests` of `KeyRingKeyId.TryParse`, whose key name
   reaches the key store, as
   [ADR-1710](1710-an-os-key-store-provider-reaches-tpm-and-hsm-keys-through-cng-and-openssl-providers-and-creates-lists-and-destroys-none.md)
   decision 3 has the key ring read an identifier. Each replays a fixed seed and runs in every build.

## Options considered

- **Property tests alone.** Rejected: they get no coverage feedback, as ADR-1667 records.
- **A target that calls a remote key's internal helpers through `InternalsVisibleTo`.** Rejected: it adds the harness
  to a package, and a public remote key reaches the same code with its checks around it.
- **A libFuzzer target for `KeyRingKeyId`.** Rejected: the harness neither references nor instruments its package,
  and a property test covers its character rule.
- **Three targets that check their answers, and property tests (chosen).**

## Consequences

- A wrong answer fails a target as an unexpected exception does, and is reduced and fixed as ADR-1667 decision 6 says.
- A change to a remote key's result checks is fuzzed with no change to the harness.
- Smell: a target that checks a rule its entry point's documentation doesn't give, or that catches
  `FuzzInvariantException`.

## References

- [tests/NCode.Secrets.Fuzz](../../tests/NCode.Secrets.Fuzz/README.md)
