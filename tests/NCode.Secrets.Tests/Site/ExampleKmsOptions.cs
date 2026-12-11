// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteRemoteKeyProviderOptions
// The options of the example-kms provider, which its registration binds strictly from their section.
public sealed class ExampleKmsOptions
{
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:ExampleKms";

    // The HTTPS address of the service, which a real provider's client calls. The stand-in service needs none.
    public string? Endpoint { get; set; }
}
// end-snippet
