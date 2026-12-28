// Copyright © Erickson Lopez. MIT License.

using System.Collections.Generic;
using Microsoft.Extensions.Configuration;

namespace EricksonLopez.Security.Showcase.Support;

internal static class ShowcaseConfig
{
    internal static IConfiguration Create(params (string SettingName, string SettingValue)[] entries)
    {
        var items = new List<KeyValuePair<string, string?>>(entries.Length);
        foreach (var (settingName, settingValue) in entries)
        {
            items.Add(new KeyValuePair<string, string?>(settingName, settingValue));
        }

        return new ConfigurationBuilder()
            .AddInMemoryCollection(items)
            .Build();
    }

    internal static string Get(IConfiguration configuration, string settingName) =>
        configuration[settingName] ?? string.Empty;
}
