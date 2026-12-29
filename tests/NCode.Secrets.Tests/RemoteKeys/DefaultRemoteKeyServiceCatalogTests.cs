// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1744 decision 2.
public class DefaultRemoteKeyServiceCatalogTests : BaseTests
{
    private Mock<IRemotePublicKeyReader> CreateReaderMock(string name)
    {
        var mock = CreateStrictMock<IRemotePublicKeyReader>();
        mock.Setup(x => x.Name).Returns(name).Verifiable();
        return mock;
    }

    private IRemoteKeyService CreateReader(string name) => CreateReaderMock(name).Object;

    private IRemoteKeyDescriptorCatalog CreateDescriptorCatalog(params string[] names)
    {
        var mock = CreateStrictMock<IRemoteKeyDescriptorSource>();
        mock.Setup(x => x.Providers)
            .Returns(
                names.Select(name => new RemoteKeyProviderDescriptor { Name = name }).ToArray()
            )
            .Verifiable();
        mock.Setup(x => x.Algorithms).Returns([]).Verifiable();
        return new DefaultRemoteKeyDescriptorCatalog([mock.Object]);
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTwoServicesOfOneNameImplementOneContract_Throws()
    {
        var services = new[]
        {
            CreateReader(RemoteKeyProviderNames.AwsKms),
            CreateReader(RemoteKeyProviderNames.AwsKms),
        };
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new DefaultRemoteKeyServiceCatalog(services, descriptorCatalog)
        );

        Assert.Contains("more than once for IRemotePublicKeyReader", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTwoServicesOfOneNameImplementDifferentContracts_JoinsThem()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var signerMock = CreateStrictMock<IRemoteKeySigner>();
        signerMock.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = new DefaultRemoteKeyServiceCatalog(
            [readerMock.Object, signerMock.Object],
            descriptorCatalog
        );

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.Same(readerMock.Object, services.PublicKeyReader);
        Assert.Same(signerMock.Object, services.Signer);
        Assert.Null(services.Decryptor);
        Assert.Null(services.KeyAgreement);
        Assert.Null(services.Decapsulator);
        Assert.Null(services.Manager);
    }

    [Fact]
    public void Constructor_WhenOneServiceImplementsSeveralContracts_TakesEachOfThem()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var decryptor = readerMock.As<IRemoteKeyDecryptor>();
        var agreement = readerMock.As<IRemoteKeyAgreement>();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = new DefaultRemoteKeyServiceCatalog([readerMock.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.Same(decryptor.Object, services.Decryptor);
        Assert.Same(agreement.Object, services.KeyAgreement);
    }

    [Fact]
    public void Constructor_WhenANameHasNoPublicKeyReader_Throws()
    {
        var signerMock = CreateStrictMock<IRemoteKeySigner>();
        signerMock.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new DefaultRemoteKeyServiceCatalog([signerMock.Object], descriptorCatalog)
        );

        Assert.Contains("has no public key reader", exception.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("AWS-KMS")]
    [InlineData("aws_kms")]
    [InlineData("-aws")]
    [InlineData("aws-")]
    [InlineData("aws--kms")]
    public void Constructor_WhenServiceNameIsInvalid_Throws(string name)
    {
        var services = new[] { CreateReader(name) };
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new DefaultRemoteKeyServiceCatalog(services, descriptorCatalog)
        );

        Assert.Contains("is not valid", exception.Message);
    }

    [Fact]
    public void Constructor_WhenServiceHasNoDescriptor_Throws()
    {
        var services = new[] { CreateReader(RemoteKeyProviderNames.AwsKms) };
        var descriptorCatalog = CreateDescriptorCatalog();

        Assert.Throws<InvalidOperationException>(() =>
            new DefaultRemoteKeyServiceCatalog(services, descriptorCatalog)
        );
    }

    [Fact]
    public void Constructor_WhenDescriptorHasNoService_Throws()
    {
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        Assert.Throws<InvalidOperationException>(() =>
            new DefaultRemoteKeyServiceCatalog([], descriptorCatalog)
        );
    }

    #endregion

    #region TryGetServices Tests

    [Fact]
    public void TryGetServices_WhenRegistered_ReturnsTheServicesOfTheName()
    {
        var aws = CreateReader(RemoteKeyProviderNames.AwsKms);
        var azure = CreateReaderMock(RemoteKeyProviderNames.AzureKeyVault);
        var descriptorCatalog = CreateDescriptorCatalog(
            RemoteKeyProviderNames.AwsKms,
            RemoteKeyProviderNames.AzureKeyVault
        );
        var catalog = new DefaultRemoteKeyServiceCatalog([aws, azure.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AzureKeyVault, out var services));
        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, services.Name);
        Assert.Same(azure.Object, services.PublicKeyReader);
        Assert.Null(services.Manager);
    }

    [Fact]
    public void TryGetServices_WhenTheServiceHasAManager_ReturnsItBehindTheRecordingManager()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var managerMock = readerMock.As<IRemoteKeyManager>();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = new DefaultRemoteKeyServiceCatalog([readerMock.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));

        var recording = Assert.IsType<RecordingRemoteKeyManager>(services.Manager);
        Assert.Same(managerMock.Object, recording.Inner);
    }

    [Fact]
    public async Task TryGetServices_WhenTheManagerDestroysAKey_RecordsTheCall()
    {
        const string name = "catalog-telemetry-kms";
        var readerMock = CreateReaderMock(name);
        var managerMock = readerMock.As<IRemoteKeyManager>();
        managerMock
            .Setup(x => x.DestroyKeyAsync("key-1", CancellationToken.None))
            .Returns(ValueTask.CompletedTask)
            .Verifiable();
        var descriptorCatalog = CreateDescriptorCatalog(name);
        var catalog = new DefaultRemoteKeyServiceCatalog([readerMock.Object], descriptorCatalog);
        Assert.True(catalog.TryGetServices(name, out var services));
        var manager = services.Manager;
        Assert.NotNull(manager);
        using var recorder = new RemoteKeyTelemetryRecorder(name);

        await manager.DestroyKeyAsync("key-1", CancellationToken.None);

        var tags = recorder.CreateTags("destroy_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public void TryGetServices_WhenNotRegistered_ReturnsFalse()
    {
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = new DefaultRemoteKeyServiceCatalog(
            [CreateReader(RemoteKeyProviderNames.AwsKms)],
            descriptorCatalog
        );

        Assert.False(
            catalog.TryGetServices(RemoteKeyProviderNames.GoogleCloudKms, out var services)
        );
        Assert.Null(services);
    }

    [Fact]
    public void TryGetServices_ComparesTheNameOrdinally()
    {
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = new DefaultRemoteKeyServiceCatalog(
            [CreateReader(RemoteKeyProviderNames.AwsKms)],
            descriptorCatalog
        );

        Assert.False(catalog.TryGetServices("AWS-KMS", out _));
    }

    #endregion
}
