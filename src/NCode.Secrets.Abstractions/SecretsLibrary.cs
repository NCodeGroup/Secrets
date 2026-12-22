// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Registration;

namespace NCode.Secrets;

/// <summary>
/// Provides a type discriminator for <c>IServiceBuilder&lt;T&gt;</c>.
/// </summary>
/// <seealso href="/start/quick-start/"/>
[PublicAPI]
public readonly struct SecretsLibrary : IRegistrationMarker<SecretsLibrary>;
