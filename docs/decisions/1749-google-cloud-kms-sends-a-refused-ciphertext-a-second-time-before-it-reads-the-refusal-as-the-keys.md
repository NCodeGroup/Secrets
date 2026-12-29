# 1749. Google Cloud KMS sends a refused ciphertext a second time before it reads the refusal as the key's

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1568

## Context

ADR-1568 decision 8 leaves each repeatable call to the retry of the service's own client library and says the product
adds no retry layer. Google Cloud KMS checks the CRC32C checksum of a decryption's or decapsulation's ciphertext and,
when the checksum doesn't match, answers `INVALID_ARGUMENT` and asks the client to retry a limited number of times
([data integrity guidelines](https://docs.cloud.google.com/kms/docs/data-integrity-guidelines)). A ciphertext that the
key refuses answers the same status. The client library's retry, `GoogleCloudKmsCallSettings.Retrying`, repeats a call
only on `RESOURCE_EXHAUSTED`, `UNAVAILABLE` and `DEADLINE_EXCEEDED`, so it never repeats a call that answered
`INVALID_ARGUMENT`. Issue [#261](https://github.com/NCodeGroup/Secrets/issues/261) asks the provider to tell a request
damaged on its way from a ciphertext that the key refuses.

## Decision

**A Google Cloud KMS decryption or decapsulation that answers `INVALID_ARGUMENT` is sent once more, and only a second
`INVALID_ARGUMENT` fails with `CryptographicException`.**

1. **The extra send.** `GoogleCloudKmsCalls.RunRefusableAsync` sends the call a second time when the first answers
   `INVALID_ARGUMENT`, and maps a second `INVALID_ARGUMENT` to a `CryptographicException` that carries it. The
   provider's `DecryptAsync` and `DecapsulateAsync`, whose decapsulation ADR-1655 decision 4 records, go through it, and
   so does a call that ADR-1745 decision 6 sends through the same code.
2. **On top of the client library's retry.** Each of the two sends keeps the retrying call settings of ADR-1568
   decision 8, so each can make up to 4 attempts on `RESOURCE_EXHAUSTED`, `UNAVAILABLE` or `DEADLINE_EXCEEDED`; a
   failure other than `INVALID_ARGUMENT` propagates from the first send unchanged and is not sent again.
3. **Nothing else.** No other call of any provider is sent again by the product: a signature, a read, a destruction and
   every AWS KMS and Azure Key Vault call keep only their client library's retry, and a call that creates a key is made
   once.

This amends ADR-1568 decision 8, whose "the product adds no retry layer" now has this one exception.

## Options considered

- **No extra send.** Rejected: a request damaged on its way would be read as a ciphertext that the key refuses, and a
  caller would drop a ciphertext that the key can decrypt.
- **Add `INVALID_ARGUMENT` to the client library's retry filter.** Rejected: the filter applies to every retrying call,
  so a malformed signing or read request would be sent 4 times, and the last refusal would come back as an
  `RpcException` rather than a `CryptographicException`.
- **One more send for a call that sends a ciphertext (chosen).** The service's own guidance is followed for the calls
  whose refusal the provider reads as the key's.

## Consequences

- A ciphertext that the key refuses costs two calls to Cloud KMS before it fails.
- Smell: a third send, an extra send for a call that sends no ciphertext, or a refusal that fails without a second send.

## References

- ADR-1568, which this record amends
- ADR-1655, the decapsulation, and ADR-1745, the wrapper's use of the same code
- [#261](https://github.com/NCodeGroup/Secrets/issues/261), which asks for the extra send
