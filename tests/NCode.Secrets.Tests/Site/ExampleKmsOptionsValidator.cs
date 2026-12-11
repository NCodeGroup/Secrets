// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteRemoteKeyProviderOptionsValidator
// Fails the host's start on an endpoint that isn't an HTTPS address, and names the setting, as the built-in
// providers' validators do.
public sealed partial class ExampleKmsOptionsValidator : IValidateOptions<ExampleKmsOptions>
{
    // '\z' rather than '$', which also matches before a trailing newline. Uri.TryCreate would accept an endpoint
    // padded with whitespace, so the pattern checks the text as it was written.
    [GeneratedRegex(@"^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/?\z")]
    private static partial Regex EndpointPattern();

    public ValidateOptionsResult Validate(string? name, ExampleKmsOptions options)
    {
        var isHttps = options.Endpoint is not null && EndpointPattern().IsMatch(options.Endpoint);
        return isHttps
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                "SecretProtection:RemoteKeyProviders:ExampleKms:Endpoint must be an HTTPS address, such as https://kms.example.com."
            );
    }
}
// end-snippet
