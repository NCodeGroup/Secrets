// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// Sizes the buffer a <c>SubjectPublicKeyInfo</c> export writes into.
/// </summary>
internal static class SubjectPublicKeyInfoExportBuffer
{
    /// <summary>
    /// The size, in bytes, a <c>SubjectPublicKeyInfo</c> export first tries before it doubles.
    /// </summary>
    internal const int InitialSize = 4096;
}
