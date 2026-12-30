// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Writes the seed corpus: a folder per target, of keys this run generates in the formats the target reads. A key kind
/// the platform lacks gets no seeds, and its target starts from an empty input.
/// </summary>
// See ADR-1667 decision 4: the keys are generated as the tests build theirs, so no key is committed.
internal static class SeedCorpus
{
    /// <summary>
    /// Gets the password-based encryption of every encrypted seed, with few iterations so each run decrypts it quickly.
    /// </summary>
    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 10);

    /// <summary>
    /// Gets the start of each seed certificate's validity, a fixed instant.
    /// </summary>
    private static DateTimeOffset NotBefore { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Writes a folder of seeds for each target under the folder.
    /// </summary>
    /// <param name="folder">The folder that receives the seed corpus.</param>
    public static void Write(string folder)
    {
        foreach (var target in FuzzTargets.Names)
            Directory.CreateDirectory(Path.Join(folder, target));

        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        List<KindSeed> kinds =
        [
            new(
                "rsa",
                rsa.ExportPkcs8PrivateKey(),
                rsa.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                rsa.ExportSubjectPublicKeyInfo(),
                rsa.ExportPkcs8PrivateKeyPem(),
                rsa.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                rsa.ExportSubjectPublicKeyInfoPem()
            ),
            new(
                "ecc",
                ecdsa.ExportPkcs8PrivateKey(),
                ecdsa.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                ecdsa.ExportSubjectPublicKeyInfo(),
                ecdsa.ExportPkcs8PrivateKeyPem(),
                ecdsa.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                ecdsa.ExportSubjectPublicKeyInfoPem()
            ),
        ];
        AddPostQuantumKinds(kinds);

        foreach (var kind in kinds)
            WriteKind(folder, kind);

        WriteFile(folder, "pem", "rsa-legacy.pem", rsa.ExportRSAPrivateKeyPem());
        WriteFile(folder, "pem", "ecc-legacy.pem", ecdsa.ExportECPrivateKeyPem());
        WriteCertificates(folder, rsa, ecdsa);
        WriteSymmetric(folder);
        WriteConfiguration(folder, kinds[1]);
        WriteRemoteReferences(folder);
        WriteRemoteResults(folder, ecdsa);
    }

    // .NET 10's SLH-DSA and composite ML-DSA members are [Experimental] (SYSLIB5006); this only exports keys through
    // them, as the tests do.
    // See ADR-1597 and ADR-1605.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Adds a generated key of each post-quantum kind the platform supports.
    /// </summary>
    /// <param name="kinds">The list that receives the keys.</param>
    private static void AddPostQuantumKinds(List<KindSeed> kinds)
    {
        if (MLDsa.IsSupported)
        {
            using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            kinds.Add(
                new(
                    "ml-dsa",
                    key.ExportPkcs8PrivateKey(),
                    key.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfo(),
                    key.ExportPkcs8PrivateKeyPem(),
                    key.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfoPem()
                )
            );
        }

        if (SlhDsa.IsSupported)
        {
            using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
            kinds.Add(
                new(
                    "slh-dsa",
                    key.ExportPkcs8PrivateKey(),
                    key.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfo(),
                    key.ExportPkcs8PrivateKeyPem(),
                    key.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfoPem()
                )
            );
        }

        if (MLKem.IsSupported)
        {
            using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            kinds.Add(
                new(
                    "ml-kem",
                    key.ExportPkcs8PrivateKey(),
                    key.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfo(),
                    key.ExportPkcs8PrivateKeyPem(),
                    key.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfoPem()
                )
            );
        }

        var composite = CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256;
        if (CompositeMLDsa.IsAlgorithmSupported(composite))
        {
            using var key = CompositeMLDsa.GenerateKey(composite);
            kinds.Add(
                new(
                    "composite-ml-dsa",
                    key.ExportPkcs8PrivateKey(),
                    key.ExportEncryptedPkcs8PrivateKey(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfo(),
                    key.ExportPkcs8PrivateKeyPem(),
                    key.ExportEncryptedPkcs8PrivateKeyPem(FuzzImport.Password, Pbe),
                    key.ExportSubjectPublicKeyInfoPem()
                )
            );
        }
    }
#pragma warning restore SYSLIB5006

    /// <summary>
    /// Writes one key kind's seeds to its own target's folder and to the pkcs8, pem, spki and public-key-pem targets'
    /// folders, and its SubjectPublicKeyInfo to the remote target's folder unless it is a composite ML-DSA key, which
    /// the key factory has no remote import for.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="kind">The key kind's generated key.</param>
    private static void WriteKind(string folder, KindSeed kind)
    {
        WriteFile(folder, kind.Kind, "pkcs8.der", kind.Pkcs8);
        WriteFile(folder, kind.Kind, "encrypted-pkcs8.der", kind.EncryptedPkcs8);
        WriteFile(folder, kind.Kind, "spki.der", kind.Spki);
        WriteFile(folder, kind.Kind, "private.pem", kind.Pem);
        WriteFile(folder, kind.Kind, "encrypted.pem", kind.EncryptedPem);
        WriteFile(folder, "pkcs8", $"{kind.Kind}.der", kind.Pkcs8);
        WriteFile(folder, "pkcs8", $"{kind.Kind}-encrypted.der", kind.EncryptedPkcs8);
        WriteFile(
            folder,
            "pkcs8",
            $"{kind.Kind}-encrypted-truncated.der",
            TruncateCiphertext(kind.EncryptedPkcs8)
        );
        WriteFile(folder, "pem", $"{kind.Kind}.pem", kind.Pem);
        WriteFile(folder, "pem", $"{kind.Kind}-encrypted.pem", kind.EncryptedPem);
        var truncatedPem = PemEncoding.WriteString(
            "ENCRYPTED PRIVATE KEY",
            TruncateCiphertext(kind.EncryptedPkcs8)
        );
        WriteFile(folder, "pem", $"{kind.Kind}-encrypted-truncated.pem", truncatedPem);
        WriteFile(folder, "spki", $"{kind.Kind}.der", kind.Spki);
        WriteFile(folder, "spki", $"{kind.Kind}.pem", kind.PublicPem);
        WriteFile(folder, "public-key-pem", $"{kind.Kind}.pem", kind.PublicPem);
        if (!string.Equals(kind.Kind, "composite-ml-dsa", StringComparison.Ordinal))
            WriteFile(folder, "remote", $"{kind.Kind}.der", kind.Spki);
    }

    /// <summary>
    /// Drops the last byte of an encrypted PKCS#8 key's ciphertext, so its length isn't a whole number of cipher blocks,
    /// which the platform's block cipher refuses with an exception the key factory must report as a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <param name="encryptedPkcs8">The DER of an EncryptedPrivateKeyInfo.</param>
    private static byte[] TruncateCiphertext(byte[] encryptedPkcs8)
    {
        var reader = new AsnReader(encryptedPkcs8, AsnEncodingRules.DER).ReadSequence();
        var algorithm = reader.ReadEncodedValue();
        var ciphertext = reader.ReadOctetString();

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(algorithm.Span);
            writer.WriteOctetString(ciphertext.AsSpan(0, ciphertext.Length - 1));
        }

        return writer.Encode();
    }

    /// <summary>
    /// Writes a self-signed RSA and elliptic-curve certificate to the certificate target's folder, as DER and PEM,
    /// and the RSA one with its key as PKCS#12 to the pkcs12 target's folder.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="rsa">The RSA key.</param>
    /// <param name="ecdsa">The elliptic-curve key.</param>
    private static void WriteCertificates(string folder, RSA rsa, ECDsa ecdsa)
    {
        var notAfter = NotBefore.AddYears(1);
        var rsaRequest = new CertificateRequest(
            "CN=fuzz-rsa",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var rsaCertificate = rsaRequest.CreateSelfSigned(NotBefore, notAfter);
        var ecdsaRequest = new CertificateRequest("CN=fuzz-ecc", ecdsa, HashAlgorithmName.SHA256);
        using var ecdsaCertificate = ecdsaRequest.CreateSelfSigned(NotBefore, notAfter);

        WriteFile(folder, "certificate", "rsa.der", rsaCertificate.RawData);
        WriteFile(folder, "certificate", "rsa.pem", rsaCertificate.ExportCertificatePem());
        WriteFile(folder, "certificate", "ecc.der", ecdsaCertificate.RawData);
        WriteFile(folder, "certificate", "ecc.pem", ecdsaCertificate.ExportCertificatePem());
        WriteFile(folder, "pkcs12", "rsa.pfx", ExportPkcs12(rsaCertificate));
    }

    /// <summary>
    /// Writes 32 bytes of key material and the fuzz password to the symmetric target's folder.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    private static void WriteSymmetric(string folder)
    {
        byte[] material = [.. Enumerable.Range(0, 32).Select(x => (byte)x)];
        WriteFile(folder, "symmetric", "material.bin", material);
        WriteFile(folder, "symmetric", "password.txt", FuzzImport.Password);
    }

    /// <summary>
    /// Writes an input for each source of key material the configuration target chooses by the input's first byte.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="ecc">The elliptic-curve key, which the PEM inputs hold.</param>
    private static void WriteConfiguration(string folder, KindSeed ecc)
    {
        var symmetricKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"u8;
        var pfx = File.ReadAllBytes(Path.Join(folder, "pkcs12", "rsa.pfx"));
        WriteFile(
            folder,
            "configuration",
            "symmetric",
            [ConfigurationTarget.SymmetricSource, .. symmetricKey]
        );
        WriteFile(
            folder,
            "configuration",
            "pem",
            [ConfigurationTarget.PemSource, .. SecureEncoding.UTF8.GetBytes(ecc.Pem)]
        );
        WriteFile(
            folder,
            "configuration",
            "encrypted-pem",
            [
                ConfigurationTarget.EncryptedPemSource,
                .. SecureEncoding.UTF8.GetBytes(ecc.EncryptedPem),
            ]
        );
        WriteFile(folder, "configuration", "pkcs12", [ConfigurationTarget.Pkcs12Source, .. pfx]);
        WriteRemoteConfiguration(folder, "remote-ecc", ["ecc", "256", "P-256", "ES256"]);
        WriteRemoteConfiguration(folder, "remote-rsa", ["rsa", "2048", string.Empty, "RS256"]);
        WriteRemoteConfiguration(folder, "remote-ecc-refused", ["ecc", "384", "P-384", "ES384"]);
    }

    /// <summary>
    /// Writes an input of the configuration target's remote source: a reference to the key <c>fuzz-key</c> of the
    /// configuration target's provider, then the row settings, one to a line.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="name">The file's name.</param>
    /// <param name="settings">The row settings in the order the target reads them: the key type, the key size in bits,
    /// the curve or an empty string for none, and the entry's algorithm, which chooses the provider's row.</param>
    private static void WriteRemoteConfiguration(string folder, string name, string[] settings)
    {
        var reference = $"{ConfigurationRemoteKeyProvider.ProviderName}:{FuzzImport.KeyId}";
        string[] lines = [reference, .. settings];
        var text = SecureEncoding.UTF8.GetBytes(string.Join('\n', lines));
        WriteFile(folder, "configuration", name, [ConfigurationTarget.RemoteSource, .. text]);
    }

    /// <summary>
    /// Writes a remote key reference of each provider package's form to the remote-reference target's folder.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    private static void WriteRemoteReferences(string folder)
    {
        WriteFile(
            folder,
            "remote-reference",
            "aws-kms.txt",
            "aws-kms:arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        );
        WriteFile(
            folder,
            "remote-reference",
            "azure-key-vault.txt",
            "azure-key-vault:https://fuzz.vault.azure.net/keys/signing"
        );
        WriteFile(
            folder,
            "remote-reference",
            "google-cloud-kms.txt",
            "google-cloud-kms:projects/fuzz/locations/global/keyRings/fuzz/cryptoKeys/signing"
        );
        WriteFile(folder, "remote-reference", "key-ring.txt", "key-ring:tpm/signing-2026");
    }

    /// <summary>
    /// Writes a well-formed result of each operation to the remote-result target's folder: the operation byte, the
    /// result's length, little-endian, and the result.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="ecdsa">The elliptic-curve key, which signs the DER ECDSA signature.</param>
    private static void WriteRemoteResults(string folder, ECDsa ecdsa)
    {
        var der = ecdsa.SignData(
            RemoteResultTarget.Data,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence
        );
        byte[] secret =
        [
            .. Enumerable.Range(0, RemoteResultTarget.MlKemSharedSecretLength).Select(x => (byte)x),
        ];
        WriteRemoteResult(folder, "ecdsa-sign", RemoteResultTarget.EcdsaSignOperation, der);
        WriteRemoteResult(folder, "rsa-decrypt", RemoteResultTarget.RsaDecryptOperation, secret);
        WriteRemoteResult(
            folder,
            "ml-kem-decapsulate",
            RemoteResultTarget.MlKemDecapsulateOperation,
            secret
        );
    }

    /// <summary>
    /// Writes one input of the remote-result target: the operation byte, the result's length, little-endian, and the
    /// result.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="name">The file's name.</param>
    /// <param name="operation">The operation byte.</param>
    /// <param name="result">The result the provider returns.</param>
    private static void WriteRemoteResult(string folder, string name, byte operation, byte[] result)
    {
        var seed = new byte[RemoteResultTarget.HeaderLength + result.Length];
        seed[0] = operation;
        BinaryPrimitives.WriteInt32LittleEndian(seed.AsSpan(1), result.Length);
        result.CopyTo(seed, RemoteResultTarget.HeaderLength);
        WriteFile(folder, "remote-result", name, seed);
    }

    /// <summary>
    /// Exports a certificate and its private key as PKCS#12 protected by the fuzz password.
    /// </summary>
    /// <param name="certificate">The certificate, with its private key.</param>
    /// <returns>The PKCS#12 bytes.</returns>
    private static byte[] ExportPkcs12(X509Certificate2 certificate) =>
        certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, FuzzImport.Password);

    /// <summary>
    /// Writes text as UTF-8 to a seed file in a target's folder.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="target">The target whose folder receives the file.</param>
    /// <param name="name">The file's name.</param>
    /// <param name="text">The file's text.</param>
    private static void WriteFile(string folder, string target, string name, string text)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(text);
        WriteFile(folder, target, name, bytes);
    }

    /// <summary>
    /// Writes bytes to a seed file in a target's folder, creating the folder.
    /// </summary>
    /// <param name="folder">The seed corpus's folder.</param>
    /// <param name="target">The target whose folder receives the file.</param>
    /// <param name="name">The file's name.</param>
    /// <param name="bytes">The file's bytes.</param>
    private static void WriteFile(string folder, string target, string name, byte[] bytes)
    {
        var targetFolder = Directory.CreateDirectory(Path.Join(folder, target));
        File.WriteAllBytes(Path.Join(targetFolder.FullName, name), bytes);
    }
}
