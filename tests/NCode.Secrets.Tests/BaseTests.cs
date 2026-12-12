// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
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

    // The SubjectPublicKeyInfo of a key: a SEQUENCE of the algorithm identifier's SEQUENCE and the public key's BIT
    // STRING.
    protected static byte[] CreateSubjectPublicKeyInfo(string oid, byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);

            writer.WriteBitString(publicKey);
        }
        return writer.Encode();
    }
}
