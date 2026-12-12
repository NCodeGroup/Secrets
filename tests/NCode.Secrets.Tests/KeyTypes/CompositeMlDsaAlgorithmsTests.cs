// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.Tests.Keys;

namespace NCode.Secrets.Tests.KeyTypes;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the test class, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class CompositeMlDsaAlgorithmsTests
{
    // Each row is a combination's name, its object identifier (RFC 10073) and the size of its ML-DSA public key in bits.
    public static TheoryData<string, string, int> Combinations { get; } =
        new()
        {
            { "MLDSA44-RSA2048-PSS-SHA256", "1.3.6.1.5.5.7.6.37", 10496 },
            { "MLDSA44-RSA2048-PKCS15-SHA256", "1.3.6.1.5.5.7.6.38", 10496 },
            { "MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", 10496 },
            { "MLDSA44-ECDSA-P256-SHA256", "1.3.6.1.5.5.7.6.40", 10496 },
            { "MLDSA65-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.41", 15616 },
            { "MLDSA65-RSA3072-PKCS15-SHA512", "1.3.6.1.5.5.7.6.42", 15616 },
            { "MLDSA65-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.43", 15616 },
            { "MLDSA65-RSA4096-PKCS15-SHA512", "1.3.6.1.5.5.7.6.44", 15616 },
            { "MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45", 15616 },
            { "MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46", 15616 },
            { "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "1.3.6.1.5.5.7.6.47", 15616 },
            { "MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", 15616 },
            { "MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49", 20736 },
            { "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "1.3.6.1.5.5.7.6.50", 20736 },
            { "MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", 20736 },
            { "MLDSA87-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.52", 20736 },
            { "MLDSA87-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.53", 20736 },
            { "MLDSA87-ECDSA-P521-SHA512", "1.3.6.1.5.5.7.6.54", 20736 },
        };

    public static TheoryData<string, string> CombinationOids { get; } =
        new(Combinations.Select(row => (row.Data.Item1, row.Data.Item2)));

    public static TheoryData<string> CombinationNames { get; } =
        new(Combinations.Select(row => row.Data.Item1));

    private const string RsaOid = "1.2.840.113549.1.1.1";

    private static CompositeMLDsaAlgorithm GetAlgorithm(string name)
    {
        Assert.True(CompositeMlDsaAlgorithms.TryGetByName(name, out var algorithm));
        return algorithm;
    }

    #region TryGetByName Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void TryGetByName_WithACombinationName_ReturnsTheCombination(string name)
    {
        var found = CompositeMlDsaAlgorithms.TryGetByName(name, out var algorithm);

        Assert.True(found);
        Assert.NotNull(algorithm);
        Assert.Equal(name, algorithm.Name);
    }

    [Theory]
    [InlineData("MLDSA65-ECDSA-P256-SHA256")]
    [InlineData("mldsa65-ecdsa-p256-sha512")]
    [InlineData(null)]
    public void TryGetByName_WithAnotherName_ReturnsFalse(string? name)
    {
        var found = CompositeMlDsaAlgorithms.TryGetByName(name, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion

    #region TryGetByOid Tests

    [Theory]
    [MemberData(nameof(CombinationOids))]
    public void TryGetByOid_WithACombinationOid_ReturnsTheCombination(string name, string oid)
    {
        var found = CompositeMlDsaAlgorithms.TryGetByOid(oid, out var algorithm);

        Assert.True(found);
        Assert.NotNull(algorithm);
        Assert.Equal(name, algorithm.Name);
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.3.18")]
    [InlineData("1.3.6.1.5.5.7.6.55")]
    [InlineData(null)]
    public void TryGetByOid_WithAnotherOid_ReturnsFalse(string? oid)
    {
        var found = CompositeMlDsaAlgorithms.TryGetByOid(oid, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    [Theory]
    [MemberData(nameof(CombinationOids))]
    public void TryGetByOid_OfAKeyThePlatformGenerates_IsTheOidTheKeyCarries(
        string name,
        string oid
    )
    {
        var algorithm = GetAlgorithm(name);
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );
        using var key = CompositeMLDsa.GenerateKey(algorithm);
        var pkcs8 = key.ExportPkcs8PrivateKey();

        var actual = Pkcs8AlgorithmIdentifier.Read(pkcs8);

        Assert.Equal(oid, actual);
    }

    #endregion

    #region GetKeySizeBits Tests

    [Theory]
    [MemberData(nameof(Combinations))]
    public void GetKeySizeBits_OfACombination_IsItsMLDsaPublicKeySize(
        string name,
        string oid,
        int keySizeBits
    )
    {
        var byName = GetAlgorithm(name);
        Assert.True(CompositeMlDsaAlgorithms.TryGetByOid(oid, out var byOid));

        Assert.Equal(keySizeBits, CompositeMlDsaAlgorithms.GetKeySizeBits(byName));
        Assert.Equal(keySizeBits, CompositeMlDsaAlgorithms.GetKeySizeBits(byOid));
    }

    #endregion

    #region ThrowIfNotSupported Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void ThrowIfNotSupported_ForACombinationThePlatformLacks_Throws(string name)
    {
        var algorithm = GetAlgorithm(name);
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var exception = Assert.Throws<PlatformNotSupportedException>(() =>
            CompositeMlDsaAlgorithms.ThrowIfNotSupported(algorithm)
        );

        Assert.Equal(
            $"The platform does not support the composite ML-DSA combination '{name}'.",
            exception.Message
        );
    }

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void ThrowIfNotSupported_ForACombinationThePlatformHas_Returns(string name)
    {
        var algorithm = GetAlgorithm(name);
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var exception = Record.Exception(() =>
            CompositeMlDsaAlgorithms.ThrowIfNotSupported(algorithm)
        );

        Assert.Null(exception);
    }

    #endregion

    #region ReadPkcs8 Tests

    [Fact]
    public void ReadPkcs8_OfAKeyThePlatformHas_ReturnsItsCombination()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );
        using var key = CompositeMLDsa.GenerateKey(algorithm);
        var pkcs8 = key.ExportPkcs8PrivateKey();

        var actual = CompositeMlDsaAlgorithms.ReadPkcs8(pkcs8);

        Assert.Equal(algorithm, actual);
    }

    [Fact]
    public void ReadPkcs8_OfACombinationThePlatformLacks_Throws()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa44WithEd25519;
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );
        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );

        var exception = Assert.Throws<PlatformNotSupportedException>(() =>
            CompositeMlDsaAlgorithms.ReadPkcs8(pkcs8)
        );

        Assert.Equal(
            "The platform does not support the composite ML-DSA combination 'MLDSA44-Ed25519-SHA512'.",
            exception.Message
        );
    }

    [Fact]
    public void ReadPkcs8_OfAnotherAlgorithm_Throws()
    {
        using var rsa = RSA.Create(2048);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();

        var exception = Assert.Throws<CryptographicException>(() =>
            CompositeMlDsaAlgorithms.ReadPkcs8(pkcs8)
        );

        Assert.Equal(
            $"The key's algorithm '{RsaOid}' is not a composite ML-DSA combination.",
            exception.Message
        );
    }

    #endregion

    #region ReadSubjectPublicKeyInfo Tests

    [Fact]
    public void ReadSubjectPublicKeyInfo_OfAKeyThePlatformHas_ReturnsItsCombination()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );
        using var key = CompositeMLDsa.GenerateKey(algorithm);
        var spki = key.ExportSubjectPublicKeyInfo();

        var actual = CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(spki);

        Assert.Equal(algorithm, actual);
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_OfACombinationThePlatformLacks_Throws()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa44WithEd25519;
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );
        var spki = CompositeMlDsaTestMaterial.CreateSubjectPublicKeyInfo(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            new byte[1312 + 32]
        );

        var exception = Assert.Throws<PlatformNotSupportedException>(() =>
            CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(spki)
        );

        Assert.Equal(
            "The platform does not support the composite ML-DSA combination 'MLDSA44-Ed25519-SHA512'.",
            exception.Message
        );
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_OfAnotherAlgorithm_Throws()
    {
        using var rsa = RSA.Create(2048);
        var spki = rsa.ExportSubjectPublicKeyInfo();

        var exception = Assert.Throws<CryptographicException>(() =>
            CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(spki)
        );

        Assert.Equal(
            $"The key's algorithm '{RsaOid}' is not a composite ML-DSA combination.",
            exception.Message
        );
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_OfBytesThatAreNotASubjectPublicKeyInfo_Throws()
    {
        byte[] bytes = [1, 2, 3];

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(bytes)
        );

        Assert.DoesNotContain("composite ML-DSA", exception.Message);
    }

    #endregion
}

#pragma warning restore SYSLIB5006
