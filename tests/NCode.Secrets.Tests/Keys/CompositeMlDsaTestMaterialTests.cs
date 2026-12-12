// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the test class, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class CompositeMlDsaTestMaterialTests
{
    #region CreatePkcs8 Tests

    [Fact]
    public void CreatePkcs8_WritesTheOidAndThePrivateKey()
    {
        byte[] privateKey = [1, 2, 3, 4];

        var pkcs8 = CompositeMlDsaTestMaterial.CreatePkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            privateKey
        );

        var reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
        var info = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        Assert.Equal(0, (int)info.ReadInteger());
        var algorithm = info.ReadSequence();
        Assert.Equal(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            algorithm.ReadObjectIdentifier()
        );
        Assert.False(algorithm.HasData);
        Assert.Equal(privateKey, info.ReadOctetString());
        Assert.False(info.HasData);
    }

    #endregion

    #region CreateSubjectPublicKeyInfo Tests

    [Fact]
    public void CreateSubjectPublicKeyInfo_WritesTheOidAndThePublicKey()
    {
        byte[] publicKey = [5, 6, 7, 8];

        var spki = CompositeMlDsaTestMaterial.CreateSubjectPublicKeyInfo(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            publicKey
        );

        var parsed = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
        Assert.Equal(CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid, parsed.Oid.Value);
        Assert.Equal(publicKey, parsed.EncodedKeyValue.RawData);
    }

    #endregion

    #region CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8 Tests

    [Fact]
    public void CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8_ImportsAsTheBrainpoolCombination()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();

        using var key = CompositeMLDsa.ImportPkcs8PrivateKey(pkcs8);

        Assert.Equal(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1, key.Algorithm);
    }

    #endregion

    #region Encrypt Tests

    [Fact]
    public void Encrypt_WritesWhatThePasswordDecryptsAsTheCombination()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            pkcs8
        );

        using var key = CompositeMLDsa.ImportEncryptedPkcs8PrivateKey(
            CompositeMlDsaTestMaterial.Password,
            encrypted
        );

        Assert.Equal(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1, key.Algorithm);
    }

    #endregion
}

#pragma warning restore SYSLIB5006
