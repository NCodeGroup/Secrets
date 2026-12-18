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
has every key kind. A class's report can come from a run of that class alone, so two reports can come from different
machines
([ADR-1706](../../docs/decisions/1706-a-public-rsa-key-encrypts-with-the-net-objects-its-pool-keeps-as-it-verifies-with-them.md)
decision 4): each opens with BenchmarkDotNet's header of the machine, the operating system and the runtime. Compare a
change with numbers from the machine a report's header names, and record a new baseline for each class the change adds
or moves, leaving the other reports as they are: on a fresh clone of the branch, run, for each such class,

```shell
docker run --rm -v "<clone>:/src" -w /src mcr.microsoft.com/dotnet/sdk:10.0-resolute bash -c "git config --global --add safe.directory /src && dotnet run -c Release --project benchmarks/NCode.Secrets.Benchmarks -- --filter '*<class>*' --exporters github --artifacts artifacts/benchmarks"
```

where `<class>` is the class's name, such as `PublicKeyEncryptionBenchmarks`, and copy the clone's
`artifacts/benchmarks/results/NCode.Secrets.Benchmarks.<class>-report-github.md` into `Baseline`.
