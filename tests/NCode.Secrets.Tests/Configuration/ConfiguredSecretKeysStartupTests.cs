// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NCode.Secrets.Configuration;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Configuration;

// See ADR-1598 decision 5.
public class ConfiguredSecretKeysStartupTests : BaseTests
{
    private ConfiguredSecretKeyDataSource DataSource { get; }

    private ConfiguredSecretKeysStartup Startup { get; }

    public ConfiguredSecretKeysStartupTests()
    {
        var values = new Dictionary<string, string?>
        {
            ["SecretProtection:Keys:0:KeyId"] = "key-1",
            ["SecretProtection:Keys:0:SymmetricKey"] = "AQID",
        };
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var section = configuration.GetSection(ConfiguredSecretKeysOptions.DefaultSectionName);
        var curveCatalog = new DefaultEccCurveCatalog([]);
        var factory = new DefaultSecretKeyFactory(SecretKeyMaterialProtector, curveCatalog);
        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        var loader = new ConfiguredSecretKeyLoader(factory, resolver.Object);
        IValidateOptions<ConfiguredSecretKeysOptions>[] validators =
        [
            new ConfiguredSecretKeysOptionsValidator(),
        ];
        var logger = NullLogger<ConfiguredSecretKeyDataSource>.Instance;
        DataSource = new ConfiguredSecretKeyDataSource(section, loader, validators, logger);
        Startup = new ConfiguredSecretKeysStartup(DataSource);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            DataSource.Dispose();
        base.Dispose(disposing);
    }

    #region StartingAsync Tests

    [Fact]
    public async Task StartingAsync_LoadsTheKeys()
    {
        await Startup.StartingAsync(CancellationToken.None);

        var keyIds = DataSource.Collection.Select(x => x.KeyId);
        Assert.Equal(["key-1"], keyIds);
    }

    #endregion

    #region StartAsync Tests

    [Fact]
    public async Task StartAsync_LoadsNothing()
    {
        await Startup.StartAsync(CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => DataSource.Collection);
    }

    #endregion

    #region StartedAsync Tests

    [Fact]
    public async Task StartedAsync_LoadsNothing()
    {
        await Startup.StartedAsync(CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => DataSource.Collection);
    }

    #endregion

    #region StoppingAsync Tests

    [Fact]
    public async Task StoppingAsync_LoadsNothing()
    {
        await Startup.StoppingAsync(CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => DataSource.Collection);
    }

    #endregion

    #region StopAsync Tests

    [Fact]
    public async Task StopAsync_LoadsNothing()
    {
        await Startup.StopAsync(CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => DataSource.Collection);
    }

    #endregion

    #region StoppedAsync Tests

    [Fact]
    public async Task StoppedAsync_LoadsNothing()
    {
        await Startup.StoppedAsync(CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => DataSource.Collection);
    }

    #endregion
}
