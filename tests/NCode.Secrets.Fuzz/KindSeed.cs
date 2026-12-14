// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Holds one generated key of a key kind in each format the seed corpus writes.
/// </summary>
/// <param name="Kind">The key kind, which names its target, such as <c>rsa</c>.</param>
/// <param name="Pkcs8">The private key as DER PKCS#8.</param>
/// <param name="EncryptedPkcs8">The private key as DER PKCS#8 encrypted with the fuzz password.</param>
/// <param name="Spki">The public key as a DER SubjectPublicKeyInfo.</param>
/// <param name="Pem">The private key as PKCS#8 PEM text.</param>
/// <param name="EncryptedPem">The private key as encrypted PKCS#8 PEM text.</param>
/// <param name="PublicPem">The public key as <c>PUBLIC KEY</c> PEM text.</param>
// See ADR-1667 decision 4.
internal sealed record KindSeed(
    string Kind,
    byte[] Pkcs8,
    byte[] EncryptedPkcs8,
    byte[] Spki,
    string Pem,
    string EncryptedPem,
    string PublicPem
);
