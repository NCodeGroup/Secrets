// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1750 decisions 2 and 5.
public class RemoteKeyContractTests : BaseTests
{
    #region Bind Tests

    [Fact]
    public void Bind_WhenTheServiceImplementsTheContract_ReturnsIt()
    {
        var signer = CreateStrictMock<IRemoteKeySigner>();
        var recorder = CreateStrictMock<IRemoteKeyCallRecorder>();
        var contract = new RemoteKeyContract<IRemoteKeySigner> { Operations = ["sign"] };

        var bound = contract.Bind(signer.Object, recorder.Object);

        Assert.Same(signer.Object, bound);
    }

    [Fact]
    public void Bind_WhenTheServiceIsNull_Throws()
    {
        var recorder = CreateStrictMock<IRemoteKeyCallRecorder>();
        var contract = new RemoteKeyContract<IRemoteKeySigner>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            contract.Bind(null!, recorder.Object)
        );

        Assert.Equal("service", exception.ParamName);
    }

    [Fact]
    public void Bind_WhenTheRecorderIsNull_Throws()
    {
        var signer = CreateStrictMock<IRemoteKeySigner>();
        var contract = new RemoteKeyContract<IRemoteKeySigner>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            contract.Bind(signer.Object, null!)
        );

        Assert.Equal("recorder", exception.ParamName);
    }

    [Fact]
    public void Bind_WhenTheServiceDoesNotImplementTheContract_ReturnsNull()
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();
        var recorder = CreateStrictMock<IRemoteKeyCallRecorder>();
        var contract = new RemoteKeyContract<IRemoteKeySigner>();

        var bound = contract.Bind(reader.Object, recorder.Object);

        Assert.Null(bound);
    }

    [Fact]
    public void Bind_WhenTheContractRecords_ReturnsTheDecorator()
    {
        var wrapper = CreateStrictMock<IRemoteKeyWrapper>();
        var decorator = CreateStrictMock<IRemoteKeyWrapper>();
        var recorder = CreateStrictMock<IRemoteKeyCallRecorder>();
        var contract = new RemoteKeyContract<IRemoteKeyWrapper>
        {
            Recording = (inner, callRecorder) =>
            {
                Assert.Same(wrapper.Object, inner);
                Assert.Same(recorder.Object, callRecorder);
                return decorator.Object;
            },
        };

        var bound = contract.Bind(wrapper.Object, recorder.Object);

        Assert.Same(decorator.Object, bound);
    }

    #endregion

    #region TryAddRemoteKeyContract Tests

    [Fact]
    public void TryAddRemoteKeyContract_WhenCalledTwice_RegistersTheFirstDeclaration()
    {
        var first = new RemoteKeyContract<IRemoteKeySigner> { Operations = ["sign"] };
        var second = new RemoteKeyContract<IRemoteKeySigner> { Operations = ["sign"] };
        var other = new RemoteKeyContract<IRemoteKeyWrapper> { Operations = ["wrap_key"] };
        var serviceCollection = new ServiceCollection();

        serviceCollection
            .TryAddRemoteKeyContract(first)
            .TryAddRemoteKeyContract(second)
            .TryAddRemoteKeyContract(other);

        var instances = serviceCollection
            .Where(x => x.ServiceType == typeof(RemoteKeyContract))
            .Select(x => x.ImplementationInstance)
            .ToList();
        Assert.Equal([first, other], instances);
    }

    [Fact]
    public void TryAddRemoteKeyContract_WhenTheServiceCollectionIsNull_Throws()
    {
        var contract = new RemoteKeyContract<IRemoteKeySigner>();
        IServiceCollection serviceCollection = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            serviceCollection.TryAddRemoteKeyContract(contract)
        );

        Assert.Equal("serviceCollection", exception.ParamName);
    }

    [Fact]
    public void TryAddRemoteKeyContract_WhenTheContractIsNull_Throws()
    {
        var serviceCollection = new ServiceCollection();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            serviceCollection.TryAddRemoteKeyContract<IRemoteKeySigner>(null!)
        );

        Assert.Equal("contract", exception.ParamName);
    }

    #endregion

    #region ContractType Tests

    [Fact]
    public void ContractType_Always_ReturnsTheContractInterface()
    {
        var contract = new RemoteKeyContract<IRemoteKeySigner>();

        Assert.Equal(typeof(IRemoteKeySigner), contract.ContractType);
    }

    #endregion

    #region Operations Tests

    [Fact]
    public void Operations_WhenSetToADefaultArray_IsEmpty()
    {
        var contract = new RemoteKeyContract<IRemoteKeySigner> { Operations = default };

        Assert.Empty(contract.Operations);
    }

    #endregion
}
