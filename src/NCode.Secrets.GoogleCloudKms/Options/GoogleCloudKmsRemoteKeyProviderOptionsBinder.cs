// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;

namespace NCode.Secrets.GoogleCloudKms.Options;

/// <summary>
/// Binds the <c>SecretProtection:RemoteKeyProviders:GoogleCloudKms</c> section strictly onto
/// <see cref="GoogleCloudKmsRemoteKeyProviderOptions"/>, so a key that maps to no property fails the binding.
/// </summary>
// The configuration binding source generator intercepts the call to Bind below, so the binding needs no reflection
// (ADR-1654 decision 2). The same bind and rethrow is copied in ConfiguredSecretKeyDataSource.Bind,
// AwsKmsRemoteKeyProviderOptionsBinder.Bind, AzureKeyVaultRemoteKeyProviderOptionsBinder.Bind and
// KeyRingRemoteKeyProviderOptionsBinder.Bind: the generator binds only in the project that calls the binder, so the
// copies can't share one helper (ADR-1654 option (c)).
internal static class GoogleCloudKmsRemoteKeyProviderOptionsBinder
{
    /// <summary>
    /// Binds the provider's section of the configuration onto the options.
    /// </summary>
    /// <param name="configuration">The configuration that holds the provider's section.</param>
    /// <param name="options">The options to bind onto.</param>
    /// <exception cref="InvalidOperationException">The section holds a key that maps to no property, or a value that
    /// can't be converted to its property's type; the message names the section.</exception>
    public static void Bind(
        IConfiguration configuration,
        GoogleCloudKmsRemoteKeyProviderOptions options
    )
    {
        var section = configuration.GetSection(
            GoogleCloudKmsRemoteKeyProviderOptions.DefaultSectionName
        );
        try
        {
            section.Bind(options, binderOptions =>
                binderOptions.ErrorOnUnknownConfiguration = true
            );
        }
        catch (InvalidOperationException exception)
        {
            throw new InvalidOperationException(
                $"The configuration section '{section.Path}' does not match {nameof(GoogleCloudKmsRemoteKeyProviderOptions)}: {exception.Message}",
                exception
            );
        }
    }
}
