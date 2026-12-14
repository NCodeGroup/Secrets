// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the targets of the key factory's imports of one key kind: RSA, elliptic-curve, symmetric, ML-DSA,
/// SLH-DSA, ML-KEM and composite ML-DSA.
/// </summary>
// See ADR-1667.
internal static class KeyKindTargets
{
    /// <summary>
    /// Imports the input as an RSA key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Rsa(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateRsaPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateRsaEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateRsaSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateRsaPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateRsaEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as an elliptic-curve key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Ecc(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateEccPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateEccEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateEccSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateEccPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateEccEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as symmetric key material, as the stored material of the symmetric key type, and as a
    /// password that a symmetric key is created from.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Symmetric(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        var keyType = FuzzImport.SymmetricKeyType;
        FuzzImport.Attempt(() => factory.CreateSymmetric(metadata, bytes));
        FuzzImport.Attempt(() =>
            keyType.DeserializeKeyMaterial(metadata, SecretEncodings.SymmetricRaw, bytes)
        );
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateSymmetric(metadata, text.AsSpan()));
    }

    /// <summary>
    /// Imports the input as an ML-DSA (AKP) key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void MlDsa(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateAkpPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateAkpEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateAkpSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateAkpPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateAkpEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as an SLH-DSA key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void SlhDsa(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateSlhDsaPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateSlhDsaEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateSlhDsaSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateSlhDsaPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateSlhDsaEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as an ML-KEM key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void MlKem(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateMlKemPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateMlKemEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateMlKemSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateMlKemPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateMlKemEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as a composite ML-DSA key in each format the key factory reads.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void CompositeMlDsa(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateCompositeMlDsaPkcs8(metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateCompositeMlDsaEncryptedPkcs8(metadata, bytes, FuzzImport.Password)
        );
        FuzzImport.Attempt(() => factory.CreateCompositeMlDsaSpki(metadata, bytes));
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        FuzzImport.Attempt(() => factory.CreateCompositeMlDsaPem(metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateCompositeMlDsaEncryptedPem(metadata, text, FuzzImport.Password)
        );
    }
}
