// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyRing.Tests;

// The reasons a key store test gives Assert.SkipUnless, each naming the key store the test needs (ADR-1710 decision 11).
internal static class KeyStoreSkipReasons
{
    public const string WindowsCng =
        "The test needs Windows, whose CNG Microsoft Software Key Storage Provider holds the keys it creates.";
}
