// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the type, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

// Composite ML-DSA key material (RFC 10073) for combinations the platform lacks, which no BCL member generates. The
// object identifiers are RFC 10073's, read from the RFC and never from the product's catalog.
internal static class CompositeMlDsaTestMaterial
{
    public const string Password = "correct horse battery staple";

    // id-MLDSA44-Ed25519-SHA512 (RFC 10073).
    public const string MLDsa44WithEd25519Oid = "1.3.6.1.5.5.7.6.39";

    // id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 (RFC 10073).
    public const string MLDsa65WithECDsaBrainpoolP256r1Oid = "1.3.6.1.5.5.7.6.47";

    // brainpoolP256r1 (RFC 5639).
    private const string BrainpoolP256r1Oid = "1.3.36.3.3.2.8.1.1.7";

    public static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    // A PrivateKeyInfo (RFC 5208) of version 0, the OID without parameters, and the private key given.
    public static byte[] CreatePkcs8(string oid, ReadOnlySpan<byte> privateKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);

            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);

            writer.WriteOctetString(privateKey);
        }
        return writer.Encode();
    }

    // A SubjectPublicKeyInfo (RFC 5280) of the OID without parameters and the public key given.
    public static byte[] CreateSubjectPublicKeyInfo(string oid, ReadOnlySpan<byte> publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);

            writer.WriteBitString(publicKey);
        }
        return writer.Encode();
    }

    // A random ML-DSA seed and EdDSA key (Ed25519: 32 bytes, Ed448: 57), as RFC 10073, section 5.1, writes them.
    public static byte[] CreateEdDsaPkcs8(string oid, int edDsaPrivateKeyLength)
    {
        var privateKey = RandomNumberGenerator.GetBytes(32 + edDsaPrivateKeyLength);
        return CreatePkcs8(oid, privateKey);
    }

    // An MLDSA65-ECDSA-brainpoolP256r1-SHA512 key: a random ML-DSA seed, then a new key's ECPrivateKey (RFC 5915) with
    // its curve's OID and no public key, as RFC 10073, section 5.1, and .NET write it.
    public static byte[] CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var parameters = ecdsa.ExportParameters(includePrivateParameters: true);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(parameters.D);
            var curveTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            using (writer.PushSequence(curveTag))
                writer.WriteObjectIdentifier(BrainpoolP256r1Oid);
        }
        var seed = RandomNumberGenerator.GetBytes(32);
        byte[] privateKey = [.. seed, .. writer.Encode()];
        return CreatePkcs8(MLDsa65WithECDsaBrainpoolP256r1Oid, privateKey);
    }

    // The PKCS#8 encrypted with Password and Pbe, by the BCL's encryption, as a key of the combination given.
    public static byte[] Encrypt(CompositeMLDsaAlgorithm algorithm, byte[] pkcs8)
    {
        using var key = new Pkcs8OnlyCompositeMLDsa(algorithm, pkcs8);
        return key.ExportEncryptedPkcs8PrivateKey(Password, Pbe);
    }
}

#pragma warning restore SYSLIB5006
