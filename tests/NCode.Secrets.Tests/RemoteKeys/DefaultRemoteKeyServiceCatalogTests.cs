// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1744 decision 2 and ADR-1750 decision 4.
public class DefaultRemoteKeyServiceCatalogTests : BaseTests
{
    private Mock<IRemotePublicKeyReader> CreateReaderMock(string name)
    {
        var mock = CreateStrictMock<IRemotePublicKeyReader>();
        mock.Setup(x => x.Name).Returns(name).Verifiable();
        return mock;
    }

    private IRemoteKeyService CreateReader(string name) => CreateReaderMock(name).Object;

    private Mock<IRemoteKeyWrapper> CreateWrapperMock(string name)
    {
        var mock = CreateStrictMock<IRemoteKeyWrapper>();
        mock.Setup(x => x.Name).Returns(name).Verifiable();
        return mock;
    }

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

    private static DefaultRemoteKeyServiceCatalog CreateCatalog(
        IEnumerable<IRemoteKeyService> services,
        IRemoteKeyDescriptorCatalog descriptorCatalog,
        params RemoteKeyContract[] extraContracts
    ) => new(services, [.. RemoteKeyContracts.All, .. extraContracts], descriptorCatalog);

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
            CreateCatalog(services, descriptorCatalog)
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
        var catalog = CreateCatalog([readerMock.Object, signerMock.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.True(services.IsDescribed);
        Assert.Same(readerMock.Object, services.GetRequired<IRemotePublicKeyReader>());
        Assert.Same(signerMock.Object, services.GetRequired<IRemoteKeySigner>());
        Assert.Equal(2, services.Contracts.Count);
    }

    [Fact]
    public void Constructor_WhenOneServiceImplementsSeveralContracts_TakesEachOfThem()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var decryptor = readerMock.As<IRemoteKeyDecryptor>();
        var agreement = readerMock.As<IRemoteKeyAgreement>();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = CreateCatalog([readerMock.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.Same(decryptor.Object, services.GetRequired<IRemoteKeyDecryptor>());
        Assert.Same(agreement.Object, services.GetRequired<IRemoteKeyAgreement>());
    }

    [Fact]
    public void Constructor_WhenADescribedNameHasNoPublicKeyReader_Throws()
    {
        var signerMock = CreateStrictMock<IRemoteKeySigner>();
        signerMock.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([signerMock.Object], descriptorCatalog)
        );

        Assert.Contains("has no IRemotePublicKeyReader", exception.Message);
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
            CreateCatalog(services, descriptorCatalog)
        );

        Assert.Contains("is not valid", exception.Message);
    }

    [Fact]
    public void Constructor_WhenAServiceThatNeedsADescriptorHasNone_Throws()
    {
        var services = new[] { CreateReader(RemoteKeyProviderNames.AwsKms) };
        var descriptorCatalog = CreateDescriptorCatalog();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog(services, descriptorCatalog)
        );

        Assert.Contains("is not described", exception.Message);
    }

    [Fact]
    public void Constructor_WhenDescriptorHasNoService_Throws()
    {
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([], descriptorCatalog)
        );

        Assert.Contains("is described but not registered", exception.Message);
    }

    [Fact]
    public void Constructor_WhenAServiceImplementsNoContract_Throws()
    {
        var service = CreateStrictMock<IRemoteKeyService>();
        service.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([service.Object], CreateDescriptorCatalog())
        );

        Assert.Contains("implements no registered remote key contract", exception.Message);
    }

    [Fact]
    public void Constructor_WhenAContractIsDeclaredTwice_Throws()
    {
        var contract = new RemoteKeyContract<IRemoteKeySigner> { Operations = ["sign_again"] };

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([], CreateDescriptorCatalog(), contract)
        );

        Assert.Contains("IRemoteKeySigner is declared more than once", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTwoContractsDeclareOneOperation_Throws()
    {
        var contract = new RemoteKeyContract<ITestRemoteKeyContract> { Operations = ["sign"] };

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([], CreateDescriptorCatalog(), contract)
        );

        Assert.Contains("'sign' is declared by more than one", exception.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Sign")]
    [InlineData("1sign")]
    [InlineData("sign-key")]
    [InlineData("_sign")]
    public void Constructor_WhenAnOperationIsInvalid_Throws(string operation)
    {
        var contract = new RemoteKeyContract<ITestRemoteKeyContract> { Operations = [operation] };

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([], CreateDescriptorCatalog(), contract)
        );

        var expected =
            $"The operation '{operation}' of the remote key contract ITestRemoteKeyContract is not valid.";
        Assert.Equal(expected, exception.Message);
    }

    [Fact]
    public void Constructor_WhenAContractIsNotAnInterface_Throws()
    {
        var contract = new RemoteKeyContract<TestRemoteKeyService>();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog([], CreateDescriptorCatalog(), contract)
        );

        Assert.Contains("is not an interface", exception.Message);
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
        var catalog = CreateCatalog([aws, azure.Object], descriptorCatalog);

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AzureKeyVault, out var services));
        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, services.Name);
        Assert.Same(azure.Object, services.GetRequired<IRemotePublicKeyReader>());
        Assert.False(services.TryGet<IRemoteKeyManager>(out _));
        Assert.Equal(
            new HashSet<string>
            {
                RemoteKeyProviderNames.AwsKms,
                RemoteKeyProviderNames.AzureKeyVault,
            },
            catalog.Names.ToHashSet()
        );
    }

    [Fact]
    public void TryGetServices_WhenTheServiceHasAManager_ReturnsItBehindTheRecordingManager()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var managerMock = readerMock.As<IRemoteKeyManager>();
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = CreateCatalog([readerMock.Object], descriptorCatalog);

        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out var manager)
        );

        var recording = Assert.IsType<RecordingRemoteKeyManager>(manager);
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
        var catalog = CreateCatalog([readerMock.Object], descriptorCatalog);
        Assert.True(catalog.TryGet<IRemoteKeyManager>(name, out var manager));
        using var recorder = new RemoteKeyTelemetryRecorder(name);

        await manager.DestroyKeyAsync("key-1", CancellationToken.None);

        var tags = recorder.CreateTags("destroy_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public void TryGetServices_WhenNotRegistered_ReturnsFalse()
    {
        var descriptorCatalog = CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms);
        var catalog = CreateCatalog(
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
        var catalog = CreateCatalog(
            [CreateReader(RemoteKeyProviderNames.AwsKms)],
            descriptorCatalog
        );

        Assert.False(catalog.TryGetServices("AWS-KMS", out _));
    }

    #endregion

    #region Wrapper Tests

    [Fact]
    public void TryGet_WhenAWrapperIsRegisteredAlone_ReturnsItBehindTheRecordingWrapper()
    {
        var wrapperMock = CreateWrapperMock(RemoteKeyProviderNames.AwsKms);
        var catalog = CreateCatalog([wrapperMock.Object], CreateDescriptorCatalog());

        Assert.True(
            catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AwsKms, out var wrapper)
        );

        var recording = Assert.IsType<RecordingRemoteKeyWrapper>(wrapper);
        Assert.Same(wrapperMock.Object, recording.Inner);
        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.False(services.IsDescribed);
        Assert.False(services.TryGet<IRemotePublicKeyReader>(out _));
    }

    [Fact]
    public void TryGet_WhenAWrapperIsRegisteredBesideTheProvider_JoinsTheirContracts()
    {
        var readerMock = CreateReaderMock(RemoteKeyProviderNames.AwsKms);
        var wrapperMock = CreateWrapperMock(RemoteKeyProviderNames.AwsKms);
        var catalog = CreateCatalog(
            [readerMock.Object, wrapperMock.Object],
            CreateDescriptorCatalog(RemoteKeyProviderNames.AwsKms)
        );

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));

        Assert.True(services.IsDescribed);
        Assert.True(services.TryGet<IRemoteKeyWrapper>(out _));
        Assert.Same(readerMock.Object, services.GetRequired<IRemotePublicKeyReader>());
    }

    [Fact]
    public void TryGet_WhenNoWrapperIsRegistered_ReturnsFalse()
    {
        var catalog = CreateCatalog([], CreateDescriptorCatalog());

        Assert.False(
            catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AwsKms, out var wrapper)
        );
        Assert.Null(wrapper);
        Assert.Empty(catalog.Names);
    }

    [Fact]
    public void Constructor_WhenTwoWrappersHaveOneName_Throws()
    {
        var wrappers = new[]
        {
            CreateWrapperMock(RemoteKeyProviderNames.AwsKms).Object,
            CreateWrapperMock(RemoteKeyProviderNames.AwsKms).Object,
        };

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog(wrappers, CreateDescriptorCatalog())
        );

        Assert.Contains(
            "service 'aws-kms' is registered more than once for IRemoteKeyWrapper",
            exception.Message
        );
    }

    [Fact]
    public void Constructor_WhenAWrapperNameIsInvalid_Throws()
    {
        var wrappers = new[] { CreateWrapperMock("Not Valid").Object };

        var exception = Assert.Throws<InvalidOperationException>(() =>
            CreateCatalog(wrappers, CreateDescriptorCatalog())
        );

        Assert.Contains("name 'Not Valid' is not valid", exception.Message);
    }

    [Fact]
    public async Task TryGet_WhenTheWrapperWrapsAndUnwraps_RecordsEachCall()
    {
        const string name = "catalog-wrap-kms";
        var request = new RemoteKeyWrapRequest { KeyId = "key-1", Label = "label" };
        var writer = new ArrayBufferWriter<byte>();
        var wrapperMock = CreateWrapperMock(name);
        wrapperMock
            .Setup(x =>
                x.WrapAsync(
                    request,
                    It.IsAny<ReadOnlyMemory<byte>>(),
                    writer,
                    CancellationToken.None
                )
            )
            .ReturnsAsync(new RemoteKeyWrapResult { KeyId = "key-1/1" })
            .Verifiable();
        wrapperMock
            .Setup(x =>
                x.UnwrapAsync(
                    request,
                    It.IsAny<ReadOnlyMemory<byte>>(),
                    writer,
                    CancellationToken.None
                )
            )
            .ThrowsAsync(new CryptographicException())
            .Verifiable();
        var catalog = CreateCatalog([wrapperMock.Object], CreateDescriptorCatalog());
        Assert.True(catalog.TryGet<IRemoteKeyWrapper>(name, out var wrapper));
        using var recorder = new RemoteKeyTelemetryRecorder(name);

        var result = await wrapper.WrapAsync(request, new byte[32], writer, CancellationToken.None);
        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await wrapper.UnwrapAsync(request, new byte[40], writer, CancellationToken.None)
        );

        Assert.Equal("key-1/1", result.KeyId);
        Assert.Equal(2, recorder.Activities.Count);
        Assert.Equal(
            "wrap_key",
            recorder.Activities[0].GetTagItem("ncode.secrets.remote_key.operation")
        );
        Assert.Equal(
            "unwrap_key",
            recorder.Activities[1].GetTagItem("ncode.secrets.remote_key.operation")
        );
        Assert.Null(recorder.Activities[0].GetTagItem("ncode.secrets.remote_key.algorithm"));
    }

    #endregion

    // A contract that no package declares, for the checks of a declaration.
    private interface ITestRemoteKeyContract : IRemoteKeyService;

    // A class that extends IRemoteKeyService, which no declaration may name.
    private abstract class TestRemoteKeyService : IRemoteKeyService
    {
        public abstract string Name { get; }

        public abstract bool TryValidateKeyId(
            string keyId,
            [NotNullWhen(false)] out string? failure
        );

        public abstract bool TryValidateIdentity(
            string identity,
            [NotNullWhen(false)] out string? failure
        );

        public abstract bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location);
    }
}
