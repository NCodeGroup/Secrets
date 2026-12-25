// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Collections;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using NCode.Secrets.Tests.Keys;

namespace NCode.Secrets.Tests.Collections;

// See ADR-1595 decision 2 and ADR-1721 decision 1.
public class SecretKeyCriteriaExtensionsTests
{
    #region Matches Tests

    [Fact]
    public void Matches_WhenCriteriaAreDefault_MatchesAnyKey()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(default);

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyIdIsTheSame_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata { KeyId = "Key-1" });

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "Key-1" });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyIdDiffersOnlyInCase_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { KeyId = "Key-1" });

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "key-1" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoKeyId_DoesNotMatchAKeyId()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "key-1" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyTypeIsTheSame_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Symmetric });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyTypeDiffers_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Rsa });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoUse_MatchesAnyUse()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasAnotherUse_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Use = SecretKeyUses.Encryption });

        var matches = key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoAlgorithm_MatchesAnyAlgorithm()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { Algorithm = "HS256" });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasAnotherAlgorithm_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Algorithm = "HS512" });

        var matches = key.Matches(new SecretKeyCriteria { Algorithm = "HS256" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfASymmetricKey_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAPublicKey_DoesNotMatch()
    {
        var key = new StubAsymmetricSecretKey(new KeyMetadata(), hasPrivateKey: false);

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAKeyThatHoldsIt_Matches()
    {
        var key = new StubAsymmetricSecretKey(new KeyMetadata(), hasPrivateKey: true);

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfARemoteKey_Matches()
    {
        var key = new StubRemoteSecretKey(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAnotherKind_DoesNotMatch()
    {
        var key = new TestSecretKey(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyIsNull_Throws()
    {
        SecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => key.Matches(default));

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    private static StubSymmetricSecretKey CreateSymmetric(KeyMetadata metadata) => new(metadata);

    // A symmetric key whose material no test reads.
    private sealed class StubSymmetricSecretKey(KeyMetadata metadata) : SymmetricSecretKey
    {
        public override KeyMetadata Metadata { get; } = metadata;

        public override int KeySizeBits => 128;

        public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
            throw new NotSupportedException();
    }

    // An asymmetric key that holds its private half or only its public half, whose material no test reads.
    private sealed class StubAsymmetricSecretKey(KeyMetadata metadata, bool hasPrivateKey)
        : AsymmetricSecretKey(metadata, 2048, certificateRawData: null)
    {
        public override string KeyType => SecretKeyTypes.Rsa;

        public override bool HasPrivateKey { get; } = hasPrivateKey;

        public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination) =>
            throw new NotSupportedException();
    }

    // A key whose private half a key management service holds, so it holds no private half in this process.
    private sealed class StubRemoteSecretKey(KeyMetadata metadata)
        : AsymmetricSecretKey(metadata, 2048, certificateRawData: null),
            IRemoteSecretKey
    {
        public override string KeyType => SecretKeyTypes.Rsa;

        public override bool HasPrivateKey => false;

        public RemoteKeyBinding Binding => throw new NotSupportedException();

        public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination) =>
            throw new NotSupportedException();

        public ValueTask<int> SignAsync(
            string algorithm,
            ReadOnlyMemory<byte> signingInput,
            Memory<byte> signature,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public ValueTask<int> DecryptAsync(
            string algorithm,
            ReadOnlyMemory<byte> ciphertext,
            Memory<byte> plaintext,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public ValueTask<int> DeriveSharedSecretAsync(
            string algorithm,
            ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
            Memory<byte> sharedSecret,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public ValueTask<int> DecapsulateAsync(
            string algorithm,
            ReadOnlyMemory<byte> ciphertext,
            Memory<byte> sharedSecret,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    #endregion
}
