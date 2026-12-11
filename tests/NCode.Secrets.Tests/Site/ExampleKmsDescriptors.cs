// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteRemoteKeyDescriptors
// Describes the provider, which creates no keys, and its one row: ES256 with a P-256 key.
public sealed class ExampleKmsDescriptors : IRemoteKeyDescriptorSource
{
    public IEnumerable<RemoteKeyProviderDescriptor> Providers { get; } =
    [new() { Name = ExampleKmsProvider.ProviderName, CreatesKeys = false }];

    public IEnumerable<RemoteKeyAlgorithm> Algorithms { get; } =
    [
        new RemoteSigningAlgorithm
        {
            Provider = ExampleKmsProvider.ProviderName,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "EC_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
        },
    ];
}
// end-snippet
