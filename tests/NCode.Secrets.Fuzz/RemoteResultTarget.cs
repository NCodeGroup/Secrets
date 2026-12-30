// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of the checks a remote key makes on what a key management service returns for an ECDSA
/// P-256 signature in DER, which the key converts to IEEE P1363, an RSA decryption and an ML-KEM-768 decapsulation, and
/// of the clearing of a decryption's or decapsulation's buffer when the key refuses the result.
/// </summary>
// See ADR-1724 decisions 1 and 2. The input's first byte picks the operation, its next four bytes are the length the
// provider reports, little-endian, and the rest is the result it writes.
internal static class RemoteResultTarget
{
    /// <summary>
    /// The operation byte of an ECDSA signature.
    /// </summary>
    public const byte EcdsaSignOperation = 0;

    /// <summary>
    /// The operation byte of an RSA decryption.
    /// </summary>
    public const byte RsaDecryptOperation = 1;

    /// <summary>
    /// The operation byte of an ML-KEM decapsulation, which the target skips where the platform lacks ML-KEM.
    /// </summary>
    public const byte MlKemDecapsulateOperation = 2;

    /// <summary>
    /// The number of bytes before the result: the operation byte and the reported length.
    /// </summary>
    public const int HeaderLength = 5;

    /// <summary>
    /// The length of an ML-KEM-768 shared secret, which the decapsulation must return.
    /// </summary>
    public const int MlKemSharedSecretLength = 32;

    /// <summary>
    /// The JOSE algorithm of the P-256 key that signs.
    /// </summary>
    private const string EcdsaAlgorithm = "ES256";

    /// <summary>
    /// The JOSE algorithm of the RSA key that decrypts.
    /// </summary>
    private const string RsaAlgorithm = "RSA-OAEP-256";

    /// <summary>
    /// The parameter set of the ML-KEM key that decapsulates, which is also its algorithm.
    /// </summary>
    private const string MlKemAlgorithm = "ML-KEM-768";

    /// <summary>
    /// The length of a P-256 signature in IEEE P1363, which the signature must have.
    /// </summary>
    private const int EcdsaSignatureLength = 64;

    /// <summary>
    /// The length of the 2048-bit RSA key's modulus, the most a decryption may return.
    /// </summary>
    private const int RsaModulusLength = 256;

    /// <summary>
    /// Gets the provider every key is bound to.
    /// </summary>
    private static FuzzResultProvider KeyProvider { get; } = new();

    /// <summary>
    /// Gets the data each operation sends: the signing input, the ciphertext or the encapsulation, which the seed
    /// corpus signs too. It reads no static field, so the seed corpus's use of it doesn't run this type's initializer,
    /// which builds keys through the instrumented library before the fuzzer has set up its tracing.
    /// </summary>
    public static ReadOnlySpan<byte> Data => "fuzz remote result"u8;

    /// <summary>
    /// Gets <see cref="Data"/> as the memory the operations take.
    /// </summary>
    private static ReadOnlyMemory<byte> Input { get; } = Data.ToArray();

    /// <summary>
    /// Gets the P-256 key that signs, whose provider returns DER signatures.
    /// </summary>
    private static IRemoteSecretKey EcdsaKey { get; } = CreateEcdsaKey();

    /// <summary>
    /// Gets the 2048-bit RSA key that decrypts.
    /// </summary>
    private static IRemoteSecretKey RsaKey { get; } = CreateRsaKey();

    /// <summary>
    /// Gets the ML-KEM-768 key that decapsulates, or <see langword="null"/> where the platform lacks ML-KEM.
    /// </summary>
    private static IRemoteSecretKey? MlKemKey { get; } = CreateMlKemKey();

    /// <summary>
    /// Runs the operation the input's first byte picks, answered with the input's reported length and result.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (input.Length < HeaderLength)
            return;

        KeyProvider.ReportedLength = BinaryPrimitives.ReadInt32LittleEndian(input[1..HeaderLength]);
        KeyProvider.Result = input[HeaderLength..].ToArray();
        switch (input[0] % 3)
        {
            case EcdsaSignOperation:
                Attempt(
                    EcdsaKey.SignAsync(
                        EcdsaAlgorithm,
                        Input,
                        new byte[EcdsaSignatureLength],
                        default
                    ),
                    EcdsaSignatureLength,
                    EcdsaSignatureLength,
                    secret: null
                );
                break;
            case RsaDecryptOperation:
                var plaintext = new byte[RsaModulusLength];
                Attempt(
                    RsaKey.DecryptAsync(RsaAlgorithm, Input, plaintext, default),
                    0,
                    RsaModulusLength,
                    plaintext
                );
                break;
            case MlKemDecapsulateOperation when MlKemKey is not null:
                var sharedSecret = new byte[MlKemSharedSecretLength];
                Attempt(
                    MlKemKey.DecapsulateAsync(MlKemAlgorithm, Input, sharedSecret, default),
                    MlKemSharedSecretLength,
                    MlKemSharedSecretLength,
                    sharedSecret
                );
                break;
        }
    }

    /// <summary>
    /// Reads the length an operation returns, ignoring the failures that <see cref="IRemoteKeySigner"/>,
    /// <see cref="IRemoteKeyDecryptor"/> and <see cref="IRemoteKeyDecapsulator"/> document for a result a key refuses
    /// once the operation's secret buffer is clear, and checks it.
    /// </summary>
    /// <param name="operation">The operation, which its provider completed at once.</param>
    /// <param name="minimum">The least length the operation may return.</param>
    /// <param name="maximum">The greatest length the operation may return: its buffer's length.</param>
    /// <param name="secret">The buffer of a decryption or decapsulation, which a refused result leaves clear, or
    /// <see langword="null"/> for a signature, which is no secret.</param>
    /// <exception cref="FuzzInvariantException">The operation hasn't completed, it returned a length outside
    /// <paramref name="minimum"/> to <paramref name="maximum"/>, or the key refused the result and left a byte of
    /// <paramref name="secret"/> set.</exception>
    private static void Attempt(ValueTask<int> operation, int minimum, int maximum, byte[]? secret)
    {
        if (!operation.IsCompleted)
            throw new FuzzInvariantException("The operation didn't complete at once.");

        int written;
        try
        {
            // The operation has completed, so reading its result never blocks.
#pragma warning disable RS0030
            written = operation.GetAwaiter().GetResult();
#pragma warning restore RS0030
        }
        catch (Exception exception) when (exception is CryptographicException or IOException)
        {
            // The key refused the result, as IRemoteKeySigner, IRemoteKeyDecryptor and IRemoteKeyDecapsulator
            // document: no finding, once the secret's buffer is clear, as IRemoteSecretKey documents.
            if (secret is not null && secret.AsSpan().ContainsAnyExcept((byte)0))
                throw new FuzzInvariantException(
                    "The key refused the result and left the provider's bytes in the buffer."
                );
            return;
        }

        if (written < minimum || written > maximum)
            throw new FuzzInvariantException(
                $"The operation returned {written} bytes, outside {minimum} to {maximum}."
            );
    }

    /// <summary>
    /// Creates the remote P-256 key that signs.
    /// </summary>
    /// <returns>The key.</returns>
    private static IRemoteSecretKey CreateEcdsaKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var row = new RemoteSigningAlgorithm
        {
            Provider = FuzzResultProvider.ProviderName,
            Algorithm = EcdsaAlgorithm,
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        };
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        return (IRemoteSecretKey)
            FuzzImport.KeyFactory.CreateEccRemote(FuzzImport.Metadata, spki, CreateBinding(row));
    }

    /// <summary>
    /// Creates the remote 2048-bit RSA key that decrypts.
    /// </summary>
    /// <returns>The key.</returns>
    private static IRemoteSecretKey CreateRsaKey()
    {
        using var rsa = RSA.Create(2048);
        var row = new RemoteDecryptionAlgorithm
        {
            Provider = FuzzResultProvider.ProviderName,
            Algorithm = RsaAlgorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };
        var spki = rsa.ExportSubjectPublicKeyInfo();
        return (IRemoteSecretKey)
            FuzzImport.KeyFactory.CreateRsaRemote(FuzzImport.Metadata, spki, CreateBinding(row));
    }

    // ML-KEM's SubjectPublicKeyInfo export is [Experimental] (SYSLIB5006) in .NET 10; RFC 9935 fixes its encoding.
    // See ADR-1597.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Creates the remote ML-KEM-768 key that decapsulates, where the platform has ML-KEM.
    /// </summary>
    /// <returns>The key, or <see langword="null"/> where the platform lacks ML-KEM.</returns>
    private static IRemoteSecretKey? CreateMlKemKey()
    {
        if (!MLKem.IsSupported)
            return null;

        using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var row = new RemoteKeyEncapsulationAlgorithm
        {
            Provider = FuzzResultProvider.ProviderName,
            Algorithm = MlKemAlgorithm,
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = 9472,
            Curve = MlKemAlgorithm,
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };
        var spki = key.ExportSubjectPublicKeyInfo();
        return (IRemoteSecretKey)
            FuzzImport.KeyFactory.CreateMlKemRemote(FuzzImport.Metadata, spki, CreateBinding(row));
    }
#pragma warning restore SYSLIB5006

    /// <summary>
    /// Binds a key to <see cref="FuzzResultProvider"/>, under the reference <c>fuzz-result:fuzz-key</c>, and to a
    /// mapping row.
    /// </summary>
    /// <param name="row">The mapping row.</param>
    /// <returns>The binding.</returns>
    private static RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                FuzzResultProvider.ProviderName,
                isDescribed: true,
                [
                    new(typeof(IRemotePublicKeyReader), KeyProvider),
                    new(typeof(IRemoteKeySigner), KeyProvider),
                    new(typeof(IRemoteKeyDecryptor), KeyProvider),
                    new(typeof(IRemoteKeyDecapsulator), KeyProvider),
                ]
            ),
            Reference = new RemoteKeyReference(FuzzResultProvider.ProviderName, FuzzImport.KeyId),
            Algorithm = row,
        };
}
