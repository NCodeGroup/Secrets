// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Secrets.Site;

// begin-snippet: SiteRemoteKeyProviderOptionsValidator
// Fails the host's start on an endpoint that isn't an HTTPS address, and names the setting, as the built-in
// providers' validators do.
public sealed class ExampleKmsOptionsValidator : IValidateOptions<ExampleKmsOptions>
{
    public ValidateOptionsResult Validate(string? name, ExampleKmsOptions options)
    {
        var isHttps =
            Uri.TryCreate(options.Endpoint, UriKind.Absolute, out var endpoint)
            && endpoint.Scheme == Uri.UriSchemeHttps;
        return isHttps
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                "SecretProtection:RemoteKeyProviders:ExampleKms:Endpoint must be an HTTPS address, such as https://kms.example.com."
            );
    }
}
// end-snippet
