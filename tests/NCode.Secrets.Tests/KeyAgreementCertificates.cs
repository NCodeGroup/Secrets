// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NCode.Secrets.Tests;

// Issues certificates whose key usage is key agreement alone, which .NET reads only as an ECDH key: GetECDsaPublicKey
// returns null for one, and CopyWithPrivateKey(ECDsa) refuses it (#265).
internal static class KeyAgreementCertificates
{
    // Issues a public certificate for key, signed by a new ECDSA issuer, since an ECDH key can't sign its own.
    public static X509Certificate2 Create(ECDiffieHellman key)
    {
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=test"),
            new PublicKey(key),
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyAgreement, critical: true)
        );
        var issuer = new X500DistinguishedName("CN=issuer");
        var generator = X509SignatureGenerator.CreateForECDsa(issuerKey);
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        return request.Create(issuer, generator, notBefore, notBefore.AddHours(1), [1]);
    }
}
