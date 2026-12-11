// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests;

public abstract class BaseTests : IDisposable
{
    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    private protected DefaultSecretKeyMaterialProtector SecretKeyMaterialProtector { get; } =
        new(new DefaultRandomNumberGenerator());

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
            return;
        SecretKeyMaterialProtector.Dispose();
        MockRepository.Verify();
    }

    protected Mock<T> CreateStrictMock<T>(params object[] args)
        where T : class => MockRepository.Create<T>(args);
}
