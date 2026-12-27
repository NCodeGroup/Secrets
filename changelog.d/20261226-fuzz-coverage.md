### Changed

- The fuzz harness also fuzzes the `PUBLIC KEY` PEM reader, the remote key reference parser and the checks a remote
  key makes on what a key management service returns, and fails an input whose answer breaks a rule of the entry
  point's documentation; FsCheck property tests of the reference parser and of the key ring's key identifier run in
  every build.
  ([ADR-1724](docs/decisions/1724-the-public-key-pem-reader-remote-key-references-and-service-results-are-fuzzed-and-a-target-checks-what-it-accepts.md))
