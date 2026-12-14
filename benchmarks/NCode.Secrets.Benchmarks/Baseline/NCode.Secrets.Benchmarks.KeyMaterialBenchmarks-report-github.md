```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon) (container)
Intel Core i7-10700K CPU 3.80GHz (Max: 3.79GHz), 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  DefaultJob : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3


```
| Method        | Kind             | Mean       | Error     | StdDev    | Gen0   | Allocated |
|-------------- |----------------- |-----------:|----------:|----------:|-------:|----------:|
| **RentAndReturn** | **akp**              | **188.301 μs** | **3.7197 μs** | **5.5675 μs** |      **-** |     **416 B** |
| **RentAndReturn** | **composite-ml-dsa** | **220.781 μs** | **4.2754 μs** | **6.2668 μs** |      **-** |    **1016 B** |
| **RentAndReturn** | **ecc**              |  **29.729 μs** | **0.5752 μs** | **0.7479 μs** | **0.0610** |     **720 B** |
| **RentAndReturn** | **ml-kem**           |  **44.459 μs** | **0.8525 μs** | **0.9476 μs** |      **-** |     **416 B** |
| **RentAndReturn** | **rsa**              | **286.404 μs** | **5.7093 μs** | **8.0036 μs** |      **-** |     **448 B** |
| **RentAndReturn** | **slh-dsa**          |   **4.861 μs** | **0.0971 μs** | **0.1512 μs** | **0.0458** |     **416 B** |
| **RentAndReturn** | **symmetric**        |   **1.890 μs** | **0.0314 μs** | **0.0279 μs** | **0.0191** |     **160 B** |
