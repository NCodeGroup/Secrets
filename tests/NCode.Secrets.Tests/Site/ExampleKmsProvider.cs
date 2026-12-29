// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteRemoteKeyProvider
// The provider of a key management service that no package of the library reaches. It reads a key's public half and
// signs through the service; its other members are in the second part of the class, in the file
// ExampleKmsProvider.Unsupported.cs.
public sealed partial class ExampleKmsProvider(ExampleKmsService service)
    : IRemoteKeyProvider,
        IRemotePublicKeyReader,
        IRemoteKeySigner
{
    public const string ProviderName = "example-kms";

    private ExampleKmsService Service { get; } = service;

    public string Name => ProviderName;

    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        if (keyId.Length > 0)
        {
            failure = null;
            return true;
        }

        failure = "The key identifier is empty.";
        return false;
    }

    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);
        failure = "The example service takes on no identity.";
        return false;
    }

    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        location = null;
        return false;
    }

    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        var publicKey = Service.GetPublicKey(request.KeyId);
        subjectPublicKeyInfo.Write(publicKey);
        return ValueTask.CompletedTask;
    }

    public ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        var written = Service.Sign(request.KeyId, request.Data.Span, signature.Span);
        return ValueTask.FromResult(written);
    }
}
// end-snippet
