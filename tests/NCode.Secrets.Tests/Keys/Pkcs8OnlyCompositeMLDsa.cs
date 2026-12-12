// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the type, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

// A CompositeMLDsa of any combination, one the platform lacks included, that holds a PKCS#8 private key a test builds
// and only exports it. CompositeMLDsa's ExportEncryptedPkcs8PrivateKey encrypts what TryExportPkcs8PrivateKeyCore
// writes, so a test encrypts a key of a combination the platform can't import, and hands the factory a CompositeMLDsa
// of a combination the platform lacks.
internal sealed class Pkcs8OnlyCompositeMLDsa(CompositeMLDsaAlgorithm algorithm, byte[] pkcs8)
    : CompositeMLDsa(algorithm)
{
    private byte[] Pkcs8 { get; } = pkcs8;

    protected override bool TryExportPkcs8PrivateKeyCore(
        Span<byte> destination,
        out int bytesWritten
    )
    {
        if (destination.Length < Pkcs8.Length)
        {
            bytesWritten = 0;
            return false;
        }

        Pkcs8.CopyTo(destination);
        bytesWritten = Pkcs8.Length;
        return true;
    }

    protected override int ExportCompositeMLDsaPrivateKeyCore(Span<byte> destination) =>
        throw new NotSupportedException();

    protected override int ExportCompositeMLDsaPublicKeyCore(Span<byte> destination) =>
        throw new NotSupportedException();

    protected override int SignDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    ) => throw new NotSupportedException();

    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context
    ) => throw new NotSupportedException();
}

#pragma warning restore SYSLIB5006
