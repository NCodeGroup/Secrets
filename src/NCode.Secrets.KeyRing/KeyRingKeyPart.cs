// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyRing;

/// <summary>
/// Names the part of a key that a call opens, the whole key or only its public half, by which a
/// <see cref="KeyRingGate"/> keeps the objects that its calls open.
/// </summary>
/// <param name="KeyName">The key's own name in the store.</param>
/// <param name="PublicKeyOnly">
/// <see langword="true"/> when only the key's public half is opened; otherwise, <see langword="false"/>.
/// </param>
// See ADR-1710 decision 6.
internal readonly record struct KeyRingKeyPart(string KeyName, bool PublicKeyOnly);
