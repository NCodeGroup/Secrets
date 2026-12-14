```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon) (container)
Intel Core i7-10700K CPU 3.80GHz (Max: 3.79GHz), 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method    | Size | Mean     | Error     | StdDev    | Gen0   | Gen1   | Allocated |
|---------- |----- |---------:|----------:|----------:|-------:|-------:|----------:|
| **Protect**   | **32**   | **2.582 μs** | **0.0517 μs** | **0.0531 μs** | **0.0191** |      **-** |     **184 B** |
| Unprotect | 32   | 1.934 μs | 0.0377 μs | 0.0599 μs | 0.0095 |      - |      88 B |
| **Protect**   | **1024** | **2.926 μs** | **0.0438 μs** | **0.0410 μs** | **0.1373** |      **-** |    **1176 B** |
| Unprotect | 1024 | 2.222 μs | 0.0437 μs | 0.0468 μs | 0.0076 |      - |      88 B |
| **Protect**   | **4096** | **3.859 μs** | **0.0771 μs** | **0.0947 μs** | **0.5074** | **0.0153** |    **4248 B** |
| Unprotect | 4096 | 2.736 μs | 0.0525 μs | 0.0584 μs | 0.0076 |      - |      88 B |
