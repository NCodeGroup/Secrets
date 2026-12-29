// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

public class AwsKmsCallsTests
{
    private const string KeyId =
        "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    #region CopyResult Tests

    [Fact]
    public void CopyResult_FitsInBuffer_CopiesAndReturnsLength()
    {
        using var source = new MemoryStream([1, 2, 3]);
        var destination = new byte[5];

        var length = AwsKmsCalls.CopyResult(source, destination, "The value");

        Assert.Equal(3, length);
        Assert.Equal(new byte[] { 1, 2, 3, 0, 0 }, destination);
    }

    [Fact]
    public void CopyResult_TooLong_ThrowsCryptographicException()
    {
        using var source = new MemoryStream([1, 2, 3]);
        var destination = new byte[2];

        var exception = Assert.Throws<CryptographicException>(() =>
            AwsKmsCalls.CopyResult(source, destination, "The value")
        );

        Assert.Equal("The value does not fit in the buffer.", exception.Message);
    }

    [Fact]
    public void CopyResult_Missing_ThrowsCryptographicException()
    {
        var destination = new byte[2];

        var exception = Assert.Throws<CryptographicException>(() =>
            AwsKmsCalls.CopyResult(null, destination, "The value")
        );

        Assert.Equal("The value is missing.", exception.Message);
    }

    #endregion

    #region ZeroStream Tests

    [Fact]
    public void ZeroStream_ExposableBuffer_ZeroesBuffer()
    {
        var buffer = new byte[] { 1, 2, 3 };
        using var stream = new MemoryStream(
            buffer,
            0,
            buffer.Length,
            writable: true,
            publiclyVisible: true
        );

        AwsKmsCalls.ZeroStream(stream);

        Assert.Equal(new byte[] { 0, 0, 0 }, buffer);
    }

    [Fact]
    public void ZeroStream_Null_DoesNothing()
    {
        var exception = Record.Exception(() => AwsKmsCalls.ZeroStream(null));

        Assert.Null(exception);
    }

    #endregion

    #region CheckResponse Tests

    [Fact]
    public void CheckResponse_OtherKey_ThrowsIOException()
    {
        var check = new AwsKmsResponseCheck
        {
            KeyId = KeyId,
            ResponseKeyId = "other",
            Algorithm = "RSASSA_PSS_SHA_256",
            ResponseAlgorithm = "RSASSA_PSS_SHA_256",
            Operation = "sign",
            Result = "made the signature",
        };

        var exception = Assert.Throws<IOException>(() => AwsKmsCalls.CheckResponse(check));

        Assert.Equal(
            $"AWS KMS key '{KeyId}' was asked to sign, but the service reports another key made the signature.",
            exception.Message
        );
    }

    [Fact]
    public void CheckResponse_OtherAlgorithm_ThrowsIOException()
    {
        var check = new AwsKmsResponseCheck
        {
            KeyId = KeyId,
            ResponseKeyId = KeyId,
            Algorithm = "RSASSA_PSS_SHA_256",
            ResponseAlgorithm = "RSASSA_PSS_SHA_384",
            Operation = "sign",
            Result = "made the signature",
        };

        var exception = Assert.Throws<IOException>(() => AwsKmsCalls.CheckResponse(check));

        Assert.Equal(
            $"AWS KMS key '{KeyId}' was asked to sign with 'RSASSA_PSS_SHA_256', but the service reports another algorithm made the signature.",
            exception.Message
        );
    }

    [Fact]
    public void CheckResponse_Match_DoesNotThrow()
    {
        var check = new AwsKmsResponseCheck
        {
            KeyId = KeyId,
            ResponseKeyId = KeyId,
            Algorithm = "RSASSA_PSS_SHA_256",
            ResponseAlgorithm = "RSASSA_PSS_SHA_256",
            Operation = "sign",
            Result = "made the signature",
        };

        var exception = Record.Exception(() => AwsKmsCalls.CheckResponse(check));

        Assert.Null(exception);
    }

    #endregion
}
