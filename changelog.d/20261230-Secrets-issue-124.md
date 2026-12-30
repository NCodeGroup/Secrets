### Fixed

- Importing an encrypted PKCS#8 private key, as DER or as PEM, whose ciphertext isn't a whole number of cipher blocks throws a
  `CryptographicException` for every key kind, as the other malformed keys do, instead of an
  `ArgumentOutOfRangeException`; the fuzz seed corpus carries such keys
  ([ADR-1667](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md))
