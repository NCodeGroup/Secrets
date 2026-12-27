// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Fuzz;

/// <summary>
/// The exception a target throws when an entry point accepts an input but breaks a rule its documentation gives for
/// what it returns, such as a parsed value that doesn't write back the text it was parsed from. No target ignores it,
/// so libFuzzer reports the input as a finding.
/// </summary>
/// <param name="message">What the entry point returned and which rule it breaks.</param>
// See ADR-1724 decision 2.
internal sealed class FuzzInvariantException(string message) : Exception(message);
