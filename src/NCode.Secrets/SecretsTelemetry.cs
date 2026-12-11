// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets;

/// <summary>
/// Provides the names of the activity source and the meter through which the key model traces and measures each call
/// it makes to a key management service.
/// </summary>
/// <remarks>
/// A host subscribes to both, such as with OpenTelemetry's <c>AddSource</c> and <c>AddMeter</c>, or with an
/// <c>ActivityListener</c> and a <c>MeterListener</c>. Recording costs nothing until a listener subscribes.
/// </remarks>
// See ADR-1599.
[PublicAPI]
public static class SecretsTelemetry
{
    /// <summary>
    /// The name of the activity source that starts a span for each call to a key management service.
    /// </summary>
    public const string ActivitySourceName = "NCode.Secrets";

    /// <summary>
    /// The name of the meter that counts and times each call to a key management service.
    /// </summary>
    public const string MeterName = "NCode.Secrets";
}
