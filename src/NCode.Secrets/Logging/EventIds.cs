// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Logging;

/// <summary>
/// Names the event ids of the log messages of this package, in the band from 1000 up that this package claims.
/// </summary>
internal static class EventIds
{
    /// <summary>
    /// The first event id of the band that this package claims, from which each event id is an offset.
    /// </summary>
    private const int Base = 1000;

    /// <summary>
    /// The event id of a reload of the configured secret keys that is refused.
    /// </summary>
    public const int ReloadRefused = Base + 1;
}
