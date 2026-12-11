// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;

namespace NCode.Secrets.Tests.Site;

// What the site's samples share, outside their regions.
internal static class SiteSamples
{
    public static ServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        return services.BuildServiceProvider();
    }
}
