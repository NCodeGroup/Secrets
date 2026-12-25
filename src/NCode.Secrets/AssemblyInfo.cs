// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

[assembly: InternalsVisibleTo("NCode.Secrets.Tests")]
[assembly: InternalsVisibleTo("DynamicProxyGenAssembly2")]

// See ADR-1713 decision 3: these types live in NCode.Secrets.Abstractions, so code compiled against an earlier
// NCode.Secrets finds them there.
[assembly: TypeForwardedTo(typeof(SymmetricSecretKeyExtensions))]
[assembly: TypeForwardedTo(typeof(MlDsaParameterSets))]
[assembly: TypeForwardedTo(typeof(MlKemParameterSets))]
[assembly: TypeForwardedTo(typeof(SlhDsaParameterSets))]

// See ADR-1719 decision 1: the protector's helpers live in NCode.Secrets.Abstractions too.
[assembly: TypeForwardedTo(typeof(SecretKeyMaterialProtectorExtensions))]

// See ADR-1721 decision 2: the key selection rules live in NCode.Secrets.Abstractions beside SecretKeyCriteria.
[assembly: TypeForwardedTo(typeof(SecretKeyCriteriaExtensions))]
[assembly: TypeForwardedTo(typeof(SecretKeyCollectionExtensions))]
