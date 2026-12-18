# NCode.Secrets.Benchmarks

Benchmarks of the operations every signature and decryption pays for: renting and returning a key's unprotected
material for each key kind, protecting and unprotecting key material in memory, generating and importing a key of each
kind, resolving a key by its key id and by date from a key collection of 10, 100 and 1,000 keys
([ADR-1668](../../docs/decisions/1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md)),
verifying a signature with an elliptic-curve or ML-DSA key that holds only its public half, through an exported .NET
object and through the key's own `VerifyData`
([ADR-1702](../../docs/decisions/1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md)),
and encrypting a content encryption key with an RSA key that holds only its public half, through an exported `RSA`
and through the key's own `Encrypt`
([ADR-1706](../../docs/decisions/1706-a-public-rsa-key-encrypts-with-the-net-objects-its-pool-keeps-as-it-verifies-with-them.md)).
Each one reports its allocations. The build compiles them, and nothing runs them: a benchmark of a key kind covers the
kinds the platform supports, so on Windows, whose .NET cryptography lacks SLH-DSA, it has no SLH-DSA row.

## Run them

From this folder, `dotnet run -c Release` runs every benchmark. From the repository root, BenchmarkDotNet's arguments
select some:

```shell
dotnet run -c Release --project benchmarks/NCode.Secrets.Benchmarks -- --filter '*KeyLookup*'
```

`--job Dry` runs each benchmark once, as a smoke check, and the run exits 1 when one fails.

## The baseline

[Baseline](Baseline) holds the report of each benchmark class from a run in the Linux image `AGENTS.md` names, which
has every key kind. Each report opens with BenchmarkDotNet's header of the machine, the operating system and the
runtime, and two reports can come from different machines. Compare a change with numbers from the machine a report's
header names, and record a new baseline in the change that moves one: on a fresh clone of the branch, run

```shell
docker run --rm -v "<clone>:/src" -w /src mcr.microsoft.com/dotnet/sdk:10.0-resolute bash -c "git config --global --add safe.directory /src && dotnet run -c Release --project benchmarks/NCode.Secrets.Benchmarks -- --filter '*' --exporters github --artifacts artifacts/benchmarks"
```

and copy each `artifacts/benchmarks/results/*-report-github.md` of the clone into `Baseline`.
