// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Tests;

// The reasons a post-quantum test gives Assert.SkipUnless, Assert.SkipWhen or Assert.Skip, each naming the
// algorithm and what the test needs (ADR-1606).
internal static class PostQuantumSkipReasons
{
    public const string MLDsaMissing =
        "Needs ML-DSA, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    public const string MLKemMissing =
        "Needs ML-KEM, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    public const string SlhDsaMissing =
        "Needs SLH-DSA, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and Windows has none.";

    public const string MLKemCertificateBindingMissing =
        "Needs the platform to bind an ML-KEM key to a certificate, which X509Certificate2.CopyWithPrivateKey refuses with PlatformNotSupportedException: OpenSSL binds one, and Windows and macOS bind none.";

    public const string SlhDsaCertificateBindingMissing =
        "Needs the platform to bind an SLH-DSA key to a certificate, which X509Certificate2.CopyWithPrivateKey refuses with PlatformNotSupportedException: OpenSSL binds one, and Windows and macOS bind none.";

    public const string MLDsaExternalMuMissing =
        "Needs ML-DSA to sign an external message representative μ, which the platform's cryptography can't: Windows signs none.";

    public const string Shake256Missing =
        "Needs SHAKE256, which the platform's cryptography lacks, to compute ML-DSA's message representative μ.";

    public const string MLDsaPresent =
        "Needs a platform without ML-DSA, to check its refusal, and the platform's cryptography has ML-DSA.";

    public const string MLKemPresent =
        "Needs a platform without ML-KEM, to check its refusal, and the platform's cryptography has ML-KEM.";

    public const string SlhDsaPresent =
        "Needs a platform without SLH-DSA, to check its refusal, and the platform's cryptography has SLH-DSA.";

    public const string CompositeMLDsaMissing =
        "Needs composite ML-DSA, which the platform's cryptography lacks: CompositeMLDsa.IsSupported is false where the platform has no ML-DSA.";

    public const string CompositeMLDsaPresent =
        "Needs a platform without composite ML-DSA, to check that an encrypted import doesn't try it, and the platform's cryptography has composite ML-DSA.";

    public const string CompositeMLDsaCombinationMissing =
        "Needs the composite ML-DSA combination the test names, which CompositeMLDsa.IsAlgorithmSupported says the platform's cryptography lacks.";

    public const string CompositeMLDsaCombinationPresent =
        "Needs a platform without the composite ML-DSA combination the test names, to check its refusal, and CompositeMLDsa.IsAlgorithmSupported says the platform's cryptography has it.";
}
