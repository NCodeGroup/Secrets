// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

namespace NCode.Secrets.Logging;

/// <summary>
/// Holds the source-generated log messages of this package, as extension methods on <see cref="ILogger"/>.
/// </summary>
internal static partial class Log
{
    /// <summary>
    /// Logs that a reload of the configured secret keys is refused and the keys loaded before stay in use.
    /// </summary>
    /// <param name="logger">The logger to write to.</param>
    /// <param name="exception">The exception that refused the reload.</param>
    /// <param name="reason">The message of the refusal, which never holds an entry's material or password.</param>
    [LoggerMessage(
        EventId = EventIds.ReloadRefused,
        Level = LogLevel.Error,
        Message = "A reload of the configured secret keys is refused, and the keys loaded before stay in use: {Reason}"
    )]
    public static partial void ReloadRefused(
        this ILogger logger,
        Exception exception,
        string reason
    );
}
