```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon) (container)
Intel Core i7-10700K CPU 3.80GHz (Max: 3.79GHz), 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method  | Count | Mean         | Error      | StdDev     | Gen0   | Allocated |
|-------- |------ |-------------:|-----------:|-----------:|-------:|----------:|
| **ByKeyId** | **10**    |     **10.70 ns** |   **0.234 ns** |   **0.251 ns** |      **-** |         **-** |
| ByDate  | 10    |     86.77 ns |   1.773 ns |   1.821 ns | 0.0048 |      40 B |
| **ByKeyId** | **100**   |     **14.49 ns** |   **0.315 ns** |   **0.736 ns** |      **-** |         **-** |
| ByDate  | 100   |    746.81 ns |  14.897 ns |  23.193 ns | 0.0048 |      40 B |
| **ByKeyId** | **1000**  |     **14.57 ns** |   **0.309 ns** |   **0.463 ns** |      **-** |         **-** |
| ByDate  | 1000  | 12,751.84 ns | 235.575 ns | 220.357 ns |      - |      40 B |
