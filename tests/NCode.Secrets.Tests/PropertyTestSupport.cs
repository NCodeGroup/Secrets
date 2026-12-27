// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Tests;

// What every FsCheck property test of this project shares. The PropertyTestSupport.cs of tests/NCode.Secrets.Tests,
// tests/NCode.Secrets.Abstractions.Tests and tests/NCode.Secrets.KeyRing.Tests hold the same Replay seed: change them
// together.
internal static class PropertyTestSupport
{
    // The Replay seed of every property: the random seed, a comma and an odd gamma, which FsCheck 3 requires. A fixed
    // seed makes each run, here and in CI, generate the same inputs.
    public const string Replay = "1594,1597";

    // A copy of the bytes with the byte at position, taken modulo the length, changed by XOR with change; a change of
    // zero would leave the byte as it is, so it changes the byte by one.
    public static byte[] ChangeOneByte(byte[] bytes, int position, byte change)
    {
        var changed = bytes.ToArray();
        changed[(int)((uint)position % (uint)changed.Length)] ^= (byte)(change == 0 ? 1 : change);
        return changed;
    }
}
