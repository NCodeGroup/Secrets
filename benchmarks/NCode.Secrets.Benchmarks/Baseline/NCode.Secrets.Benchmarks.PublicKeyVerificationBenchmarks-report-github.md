```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon) (container)
Intel Core i7-10700K CPU 3.80GHz (Max: 3.79GHz), 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method          | Kind | Mean      | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|---------------- |----- |----------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| **ExportAndVerify** | **akp**  | **213.14 μs** | **4.091 μs** | **4.378 μs** |  **1.00** |    **0.03** |      **-** |      **80 B** |        **1.00** |
| Verify          | akp  | 202.12 μs | 2.860 μs | 2.388 μs |  0.95 |    0.02 |      - |         - |        0.00 |
|                 |      |           |          |          |       |         |        |           |             |
| **ExportAndVerify** | **ecc**  | **100.54 μs** | **1.875 μs** | **1.662 μs** |  **1.00** |    **0.02** | **0.1221** |    **1848 B** |        **1.00** |
| Verify          | ecc  |  63.41 μs | 1.234 μs | 1.267 μs |  0.63 |    0.02 | 0.1221 |    1216 B |        0.66 |
