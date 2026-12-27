# NCode.Secrets.Fuzz

The fuzz harness of the code that reads untrusted key material, remote key references and the results a key
management service returns
([ADR-1667](../../docs/decisions/1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md),
[ADR-1724](../../docs/decisions/1724-the-public-key-pem-reader-remote-key-references-and-service-results-are-fuzzed-and-a-target-checks-what-it-accepts.md)).
Each target feeds libFuzzer's inputs to one entry point and lets through only an exception that the entry point's
documentation doesn't name, so a malformed input that throws another exception, hangs or allocates without bound
fails the run. A target also checks what its entry point returns for an input it accepts, and throws
`FuzzInvariantException` when the answer breaks a rule of the entry point's documentation. Nothing packs it, and no
test runs it: [fuzz.yml](../../.github/workflows/fuzz.yml) runs every target each day, and on a pull request that
changes the harness.

## Targets

| Target | What it imports |
| --- | --- |
| `pem` | PEM text through `ISecretKeyFactory.CreatePem` and `CreateEncryptedPem` |
| `pkcs8` | PKCS#8 through `CreatePkcs8`, `CreateEncryptedPkcs8` and each asymmetric key type's stored material |
| `spki` | A SubjectPublicKeyInfo through each asymmetric key type, as stored material and as `PUBLIC KEY` PEM |
| `certificate` | A certificate through each asymmetric key type, as stored DER and as PEM or base64 text |
| `pkcs12` | PKCS#12 through `CreatePkcs12` |
| `remote` | A SubjectPublicKeyInfo that a key management service returns, through `CreateRsaRemote`, `CreateEccRemote`, `CreateAkpRemote`, `CreateMlKemRemote` and `CreateSlhDsaRemote`, each with a fixed binding of its kind |
| `public-key-pem` | `PUBLIC KEY` PEM text through both overloads of `PublicKeyPem.ReadSubjectPublicKeyInfo`, which read the same bytes or both refuse it |
| `remote-reference` | A remote key reference through `RemoteKeyReference.TryParse`, which writes an accepted text back and returns the default for a refused one |
| `remote-result` | What a key management service returns for a remote key's ECDSA signature, RSA decryption or ML-KEM decapsulation: the first byte picks the operation, the next four the length the provider reports, little-endian, and the rest the result; a decryption or decapsulation the key refuses leaves its buffer clear |
| `configuration` | A key the configuration loader reads as a host starts, from a symmetric key, a PEM file or a PKCS#12 file, or from a remote key entry whose reference, key type, key size, curve and algorithm the input holds, one to a line, through a provider that reaches no service |
| `rsa`, `ecc`, `ml-dsa`, `slh-dsa`, `ml-kem`, `composite-ml-dsa` | That kind's PKCS#8, encrypted PKCS#8, SubjectPublicKeyInfo and PEM imports |
| `symmetric` | Symmetric material, the symmetric key type's stored material and a password |

Every encrypted input is tried with the password `fuzz-password`, which the seed corpus encrypts its keys with.

## Run a target

On Linux with clang and the .NET SDK that `global.json` pins, from the repository root:

```shell
pwsh ./build/Invoke-Fuzz.ps1 -Target pem -Seconds 60
```

On Windows or macOS, run the same command in the Linux image `AGENTS.md` names, on a fresh clone of your branch, since
a git worktree's `.git` file names a path the container can't read:

```shell
docker run --rm -v "<clone>:/src" -w /src mcr.microsoft.com/dotnet/sdk:10.0-resolute bash -c "apt-get update && apt-get install -y clang && git config --global --add safe.directory /src && pwsh ./build/Invoke-Fuzz.ps1 -Target pem -Seconds 60"
```

The script builds libfuzzer-dotnet from its pinned source, publishes the harness, instruments `NCode.Secrets.dll` and
`NCode.Secrets.Abstractions.dll`, writes a fresh seed corpus and fuzzes the target. Everything it writes is under
`artifacts/fuzz`.

## Replay and seed without libFuzzer

On any platform, `replay` runs a target on one input, or on each file of a folder, and prints each one that fails:

```shell
dotnet run --project tests/NCode.Secrets.Fuzz -- replay pem artifacts/fuzz/findings/pem
```

`seed <folder>` writes the seed corpus, a folder per target of keys the run generates, and `list` prints the targets.
No seed is committed: the keys are generated each run, as the tests build theirs.

## When a target fails

1. Download the run's `fuzz-findings-<target>` artifact, or take the input from `artifacts/fuzz/findings/<target>`.
2. Reduce it in the same Linux environment the script ran in:
   `artifacts/fuzz/libfuzzer-dotnet --target_path=artifacts/fuzz/publish/NCode.Secrets.Fuzz --target_arg=<target> -minimize_crash=1 -runs=100000 <input>`.
3. When the failure is a vulnerability, such as a hang or an allocation an attacker controls, report it privately as
   [SECURITY.md](../../SECURITY.md) says, and delete the run's artifact. Otherwise open an issue with the reduced input.
4. The fix adds a regression test that imports the reduced input and expects the documented failure.
