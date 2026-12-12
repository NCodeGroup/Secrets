// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// MLDsa.SignMu is [Experimental] (SYSLIB5006); see NCodeGroup/Jose ADR-1118.
#pragma warning disable SYSLIB5006

// See ADR-1604 decision 4.
public class MlDsaExternalMuTests
{
    // μ for the public key of 1312 bytes (byte)i and the message "abc", produced by Node.js 26 (OpenSSL) with:
    // node -e "const c=require('node:crypto');const pk=Buffer.alloc(1312);for(let i=0;i<pk.length;i++)pk[i]=i&255;
    // const tr=c.createHash('shake256',{outputLength:64}).update(pk).digest();
    // console.log(c.createHash('shake256',{outputLength:64}).update(tr).update(Buffer.from([0,0]))
    // .update(Buffer.from('abc')).digest('hex').toUpperCase())"
    private const string ExpectedMuHex =
        "FD588C65A2ABF35634D95F85C1E62012C80B206924387A2BFCA9791D2EA43B86"
        + "6F4704CDB397870CD51F53C9F36F1BC7500F9A6F1DCE6BA0E7455C7662EA2C82";

    #region Compute Tests

    [Fact]
    public void Compute_KnownPublicKeyAndMessage_WritesTheReferenceMu()
    {
        Assert.SkipUnless(Shake256.IsSupported, PostQuantumSkipReasons.Shake256Missing);

        var publicKey = new byte[1312];
        for (var i = 0; i < publicKey.Length; i++)
            publicKey[i] = (byte)i;

        var mu = new byte[MlDsaExternalMu.SizeInBytes];
        MlDsaExternalMu.Compute(publicKey, "abc"u8, mu);

        var expected = BinaryTextEncoding.DecodeToArray(ExpectedMuHex, BinaryTextFormat.HexUpper);
        Assert.Equal(expected, mu);
    }

    [Fact]
    public void Compute_WhereThePlatformSignsMu_SignsWhatPureMlDsaVerifies()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        Assert.SkipUnless(Shake256.IsSupported, PostQuantumSkipReasons.Shake256Missing);

        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var message = RandomNumberGenerator.GetBytes(5000);

        var mu = new byte[MlDsaExternalMu.SizeInBytes];
        MlDsaExternalMu.Compute(key.ExportMLDsaPublicKey(), message, mu);

        byte[] signature;
        try
        {
            signature = key.SignMu(mu);
        }
        catch (PlatformNotSupportedException)
        {
            // Windows signs no external μ. Assert.Skip throws; the throw after it only tells the compiler that
            // signature is assigned after the try statement.
            Assert.Skip(PostQuantumSkipReasons.MLDsaExternalMuMissing);
            throw;
        }

        Assert.True(key.VerifyData(message, signature));
    }

    #endregion
}

#pragma warning restore SYSLIB5006
