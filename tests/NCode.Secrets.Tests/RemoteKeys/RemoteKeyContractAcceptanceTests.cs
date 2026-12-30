// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// A package declares a contract of its own, registers it and a service that implements it, and a host finds the
// service by the contract's type and has each of its calls recorded once (ADR-1750).
public class RemoteKeyContractAcceptanceTests : BaseTests
{
    private const string ServiceName = "rotator-acceptance-kms";

    private const string RotateOperation = "rotate_key";

    /// <summary>
    /// A contract that the library doesn't declare, as a package would declare it.
    /// </summary>
    private interface IRemoteKeyRotator : IRemoteKeyService
    {
        ValueTask<int> RotateAsync(string keyId, CancellationToken cancellationToken);
    }

    private sealed class Rotator : IRemoteKeyRotator
    {
        public string Name => ServiceName;

        public int Calls { get; private set; }

        public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
        {
            failure = null;
            return true;
        }

        public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
        {
            failure = null;
            return true;
        }

        public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
        {
            location = null;
            return false;
        }

        public ValueTask<int> RotateAsync(string keyId, CancellationToken cancellationToken)
        {
            Calls++;
            return ValueTask.FromResult(Calls);
        }
    }

    private sealed class RecordingRotator(IRemoteKeyRotator inner, IRemoteKeyCallRecorder recorder)
        : IRemoteKeyRotator
    {
        public string Name => inner.Name;

        public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure) =>
            inner.TryValidateKeyId(keyId, out failure);

        public bool TryValidateIdentity(
            string identity,
            [NotNullWhen(false)] out string? failure
        ) => inner.TryValidateIdentity(identity, out failure);

        public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location) =>
            inner.TryGetLocation(keyId, out location);

        public ValueTask<int> RotateAsync(string keyId, CancellationToken cancellationToken) =>
            recorder.RecordAsync(
                RotateOperation,
                algorithm: null,
                token => inner.RotateAsync(keyId, token),
                cancellationToken
            );
    }

    private static ServiceProvider BuildServiceProvider(Rotator rotator)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        var contract = new RemoteKeyContract<IRemoteKeyRotator>
        {
            Operations = [RotateOperation],
            Recording = (inner, recorder) => new RecordingRotator(inner, recorder),
        };
        serviceCollection.TryAddRemoteKeyContract(contract);
        var descriptor = ServiceDescriptor.Singleton<IRemoteKeyService>(rotator);
        serviceCollection.TryAddEnumerable(descriptor);
        var options = new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true };
        return serviceCollection.BuildServiceProvider(options);
    }

    [Fact]
    public async Task TryGet_WithAContractAPackageRegisters_FindsTheServiceAndRecordsEachCallOnce()
    {
        var rotator = new Rotator();
        await using var provider = BuildServiceProvider(rotator);
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        Assert.True(catalog.TryGet<IRemoteKeyRotator>(ServiceName, out var found));
        var result = await found.RotateAsync("key-1", TestContext.Current.CancellationToken);

        Assert.Equal(1, result);
        Assert.Equal(1, rotator.Calls);
        var tags = telemetry.CreateTags(RotateOperation, algorithm: null, "success");
        telemetry.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task TryGetServices_WithAContractAPackageRegisters_ListsTheServiceAsNotDescribed()
    {
        var rotator = new Rotator();
        await using var provider = BuildServiceProvider(rotator);
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.Contains(ServiceName, catalog.Names);
        Assert.True(catalog.TryGetServices(ServiceName, out var services));
        Assert.False(services.IsDescribed);
    }
}
