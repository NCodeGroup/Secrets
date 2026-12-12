// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Tests;

// CI names in NCODE_SECRETS_REQUIRED_ALGORITHMS the post-quantum algorithms its runner's platform has, so a job whose
// platform lacks one fails here, where that algorithm's own tests are skipped (ADR-1606, ADR-1607).
public sealed class RequiredAlgorithmsTests
{
    private const string VariableName = "NCODE_SECRETS_REQUIRED_ALGORITHMS";

    public static TheoryData<string> AlgorithmNames { get; } =
    ["ML-DSA", "ML-KEM", "SLH-DSA", "Composite-ML-DSA"];

    private static string[] ReadRequiredNames()
    {
        var value = Environment.GetEnvironmentVariable(VariableName) ?? string.Empty;
        return value.Split(
            ',',
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries
        );
    }

    // Whether the platform's cryptography has the algorithm, or null for a name that is none of the four.
    private static bool? IsSupported(string name) =>
        name switch
        {
            "ML-DSA" => MLDsa.IsSupported,
            "ML-KEM" => MLKem.IsSupported,
            "SLH-DSA" => IsSlhDsaSupported(),
            "Composite-ML-DSA" => IsCompositeMLDsaSupported(),
            _ => null,
        };

    // SlhDsa is [Experimental] (SYSLIB5006), and this reads only its IsSupported; see ADR-1597.
#pragma warning disable SYSLIB5006
    private static bool IsSlhDsaSupported() => SlhDsa.IsSupported;
#pragma warning restore SYSLIB5006

    // CompositeMLDsa is [Experimental] (SYSLIB5006), and this reads only its IsSupported; see ADR-1605.
#pragma warning disable SYSLIB5006
    private static bool IsCompositeMLDsaSupported() => CompositeMLDsa.IsSupported;
#pragma warning restore SYSLIB5006

    #region Platform Tests

    [Theory]
    [MemberData(nameof(AlgorithmNames))]
    public void Platform_WhenTheVariableNamesTheAlgorithm_SupportsIt(string name)
    {
        var required = ReadRequiredNames();
        var isRequired = required.Contains(name);
        Assert.SkipUnless(isRequired, $"Runs only where {VariableName} names {name}.");

        var isSupported = IsSupported(name);

        Assert.True(
            isSupported,
            $"The platform's cryptography lacks {name}, which {VariableName} names."
        );
    }

    [Fact]
    public void Platform_EachNameTheVariableHolds_IsAPostQuantumAlgorithm()
    {
        var required = ReadRequiredNames();
        Assert.SkipWhen(
            required.Length == 0,
            $"Runs only where {VariableName} names an algorithm."
        );

        var unknown = required.Where(name => IsSupported(name) is null).ToArray();

        Assert.Empty(unknown);
    }

    #endregion

    #region IsSupported Tests

    [Theory]
    [MemberData(nameof(AlgorithmNames))]
    public void IsSupported_WhenTheNameIsInAlgorithmNames_KnowsIt(string name)
    {
        var isSupported = IsSupported(name);

        Assert.NotNull(isSupported);
    }

    [Fact]
    public void IsSupported_WhenTheNameIsCompositeMlDsa_IsCompositeMLDsaIsSupported()
    {
        var expected = IsCompositeMLDsaSupported();

        var isSupported = IsSupported("Composite-ML-DSA");

        Assert.Equal(expected, isSupported);
    }

    [Fact]
    public void IsSupported_WhenTheNameDiffersInCase_IsNull()
    {
        var isSupported = IsSupported("composite-ml-dsa");

        Assert.Null(isSupported);
    }

    #endregion
}
