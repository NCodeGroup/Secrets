// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyRing.Tests;

// What every FsCheck property test of this project shares.
internal static class PropertyTestSupport
{
    // The Replay seed of every property: the random seed, a comma and an odd gamma, which FsCheck 3 requires. A fixed
    // seed makes each run, here and in CI, generate the same inputs.
    public const string Replay = "1594,1597";
}
