// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;
using NCode.Secrets.Configuration;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.Logging;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Configuration;

// See ADR-1598 decisions 1 and 5.
public class ConfiguredSecretKeyDataSourceTests : BaseTests
{
    private FakeLogger<ConfiguredSecretKeyDataSource> Logger { get; } = new();

    private static IConfigurationRoot CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private ConfiguredSecretKeyDataSource CreateDataSource(
        IConfiguration configuration,
        params IEnumerable<IValidateOptions<ConfiguredSecretKeysOptions>> otherValidators
    )
    {
        var factory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        );
        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        var loader = new ConfiguredSecretKeyLoader(factory, resolver.Object);
        var section = configuration.GetSection(ConfiguredSecretKeysOptions.DefaultSectionName);
        IValidateOptions<ConfiguredSecretKeysOptions>[] validators =
        [
            new ConfiguredSecretKeysOptionsValidator(),
            .. otherValidators,
        ];
        return new ConfiguredSecretKeyDataSource(section, loader, validators, Logger);
    }

    private static (string Key, string? Value)[] K1 =>
        [
            ("SecretProtection:Keys:0:KeyId", "key-1"),
            ("SecretProtection:Keys:0:SymmetricKey", "AQID"),
        ];

    #region Collection Property Tests

    [Fact]
    public void Collection_BeforeTheKeysLoad_Throws()
    {
        var configuration = CreateConfiguration();
        using var dataSource = CreateDataSource(configuration);

        var exception = Assert.Throws<InvalidOperationException>(() => dataSource.Collection);

        Assert.Equal(
            "The configured secret keys are not loaded: the host loads them as it starts.",
            exception.Message
        );
    }

    #endregion

    #region LoadAsync Tests

    [Fact]
    public async Task LoadAsync_LoadsTheKeysInOrderAndSignalsTheChangeToken()
    {
        var configuration = CreateConfiguration([
            .. K1,
            ("SecretProtection:Keys:1:KeyId", "key-2"),
            ("SecretProtection:Keys:1:SymmetricKey", "BAUG"),
        ]);
        using var dataSource = CreateDataSource(configuration);
        var token = dataSource.GetChangeToken();

        await dataSource.LoadAsync(CancellationToken.None);

        Assert.True(token.HasChanged);
        var keyIds = dataSource.Collection.Select(x => x.KeyId);
        Assert.Equal(["key-1", "key-2"], keyIds);
    }

    [Fact]
    public async Task LoadAsync_WithAnInvalidEntry_ThrowsNamingTheEntry()
    {
        var configuration = CreateConfiguration(("SecretProtection:Keys:0:SymmetricKey", "AQID"));
        using var dataSource = CreateDataSource(configuration);

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(async () =>
            await dataSource.LoadAsync(CancellationToken.None)
        );

        Assert.Equal(["SecretProtection:Keys:0:KeyId must be set."], exception.Failures);
    }

    [Fact]
    public async Task LoadAsync_WhenAnotherValidatorRefusesTheEntries_ThrowsItsFailure()
    {
        var configuration = CreateConfiguration(K1);
        var failure = ValidateOptionsResult.Fail("A host's own rule refuses the entries.");
        var validator = CreateStrictMock<IValidateOptions<ConfiguredSecretKeysOptions>>();
        validator
            .Setup(x => x.Validate(Options.DefaultName, It.IsAny<ConfiguredSecretKeysOptions>()))
            .Returns(failure)
            .Verifiable();
        using var dataSource = CreateDataSource(configuration, validator.Object);

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(async () =>
            await dataSource.LoadAsync(CancellationToken.None)
        );

        Assert.Equal(["A host's own rule refuses the entries."], exception.Failures);
    }

    [Fact]
    public async Task LoadAsync_WithACancelledToken_ThrowsTheCancellationUnwrapped()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        using var cancellationTokenSource = new CancellationTokenSource();
        await cancellationTokenSource.CancelAsync();
        var cancellationToken = cancellationTokenSource.Token;

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await dataSource.LoadAsync(cancellationToken)
        );

        Assert.Equal(cancellationToken, exception.CancellationToken);
    }

    [Fact]
    public async Task LoadAsync_WithAKeyNoPropertyTakes_Throws()
    {
        var configuration = CreateConfiguration([
            .. K1,
            ("SecretProtection:Keys:0:Pasword", "hunter2"),
        ]);
        using var dataSource = CreateDataSource(configuration);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await dataSource.LoadAsync(CancellationToken.None)
        );

        Assert.StartsWith(
            "The configuration section 'SecretProtection:Keys'",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("hunter2", exception.Message);
    }

    #endregion

    #region Reload Tests

    [Fact]
    public async Task Reload_OnAConfigurationChange_LoadsTheNewKeysAndSignals()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);
        var token = dataSource.GetChangeToken();

        configuration["SecretProtection:Keys:1:KeyId"] = "key-2";
        configuration["SecretProtection:Keys:1:SymmetricKey"] = "BAUG";
        configuration.Reload();
        await dataSource.LastReload;

        var keyIds = dataSource.Collection.Select(x => x.KeyId);
        Assert.Equal(["key-1", "key-2"], keyIds);
        Assert.True(token.HasChanged);
    }

    [Fact]
    public async Task Reload_WithARefusedEntry_KeepsTheKeys()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        configuration["SecretProtection:Keys:0:SymmetricKey"] = "not base64url!";
        configuration.Reload();
        await dataSource.LastReload;

        var keyIds = dataSource.Collection.Select(x => x.KeyId);
        Assert.Equal(["key-1"], keyIds);
    }

    [Fact]
    public async Task Reload_WithARefusedEntry_DoesNotSignal()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);
        var token = dataSource.GetChangeToken();

        configuration["SecretProtection:Keys:0:SymmetricKey"] = "not base64url!";
        configuration.Reload();
        await dataSource.LastReload;

        Assert.False(token.HasChanged);
    }

    [Fact]
    public async Task Reload_WithARefusedEntry_LogsAnErrorWithoutTheMaterial()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        configuration["SecretProtection:Keys:0:SymmetricKey"] = "not base64url!";
        configuration.Reload();
        await dataSource.LastReload;

        var records = Logger.Collector.GetSnapshot();
        var record = Assert.Single(records);
        Assert.Equal(LogLevel.Error, record.Level);
        Assert.Equal(EventIds.ReloadRefused, record.Id.Id);
        Assert.IsType<InvalidOperationException>(record.Exception);
        Assert.Equal(
            "A reload of the configured secret keys is refused, and the keys loaded before stay in use: "
                + "The secret key entry SecretProtection:Keys:0 with the key id 'key-1' is refused: "
                + "its material is not a key the key model reads.",
            record.Message
        );
    }

    [Fact]
    public async Task Reload_WithADuplicatedKeyId_KeepsTheKeys()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        configuration["SecretProtection:Keys:1:KeyId"] = "key-1";
        configuration["SecretProtection:Keys:1:SymmetricKey"] = "BAUG";
        configuration.Reload();
        await dataSource.LastReload;

        var keyIds = dataSource.Collection.Select(x => x.KeyId);
        Assert.Equal(["key-1"], keyIds);
    }

    [Fact]
    public async Task Reload_WithADuplicatedKeyId_LogsTheValidationFailure()
    {
        var configuration = CreateConfiguration(K1);
        using var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        configuration["SecretProtection:Keys:1:KeyId"] = "key-1";
        configuration["SecretProtection:Keys:1:SymmetricKey"] = "BAUG";
        configuration.Reload();
        await dataSource.LastReload;

        var records = Logger.Collector.GetSnapshot();
        var record = Assert.Single(records);
        Assert.Equal(LogLevel.Error, record.Level);
        Assert.IsType<OptionsValidationException>(record.Exception);
        Assert.Equal(
            "A reload of the configured secret keys is refused, and the keys loaded before stay in use: "
                + "SecretProtection:Keys:1:KeyId must differ from the key id of every other entry.",
            record.Message
        );
    }

    #endregion

    #region Dispose Tests

    [Fact]
    public async Task Dispose_SignalsTheChangeToken()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);
        var token = dataSource.GetChangeToken();

        dataSource.Dispose();

        Assert.True(token.HasChanged);
    }

    [Fact]
    public async Task Dispose_RefusesReadsOfTheCollection()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        dataSource.Dispose();

        Assert.Throws<ObjectDisposedException>(() => dataSource.Collection);
    }

    [Fact]
    public void Dispose_RefusesANewChangeToken()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);

        dataSource.Dispose();

        Assert.Throws<ObjectDisposedException>(() => dataSource.GetChangeToken());
    }

    [Fact]
    public async Task Dispose_RefusesALoad()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);

        dataSource.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await dataSource.LoadAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task Dispose_CalledTwice_DoesNotThrow()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);
        await dataSource.DisposeAsync();

        var exception = Record.Exception(dataSource.Dispose);

        Assert.Null(exception);
    }

    [Fact]
    public async Task Dispose_StopsTheReloads()
    {
        var configuration = CreateConfiguration(K1);
        var dataSource = CreateDataSource(configuration);
        await dataSource.LoadAsync(CancellationToken.None);

        dataSource.Dispose();
        configuration["SecretProtection:Keys:0:SymmetricKey"] = "not base64url!";
        configuration.Reload();
        await dataSource.LastReload;

        var records = Logger.Collector.GetSnapshot();
        Assert.Empty(records);
    }

    #endregion
}
