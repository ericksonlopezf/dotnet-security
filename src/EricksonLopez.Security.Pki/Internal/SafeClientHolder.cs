// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Internal;

using System;
using System.Net.Http;

internal sealed class SafeClientHolder(HttpClient? externalClient, bool defaultAllowPrivateNetworks) : IDisposable
{
    private readonly HttpClient? _externalClient = externalClient;
    private readonly bool _defaultAllowPrivateNetworks = defaultAllowPrivateNetworks;
    private HttpClient? _publicClient;
    private HttpClient? _privateClient;
    private bool _disposed;

    internal HttpClient GetClient(bool allowPrivateNetworkResponders)
    {
        if (_externalClient is not null)
        {
            return _externalClient;
        }

        if (allowPrivateNetworkResponders || _defaultAllowPrivateNetworks)
        {
            return _privateClient ??= PkiHttpHelpers.CreateSafeHttpClient(allowPrivateNetworkResponders: true);
        }

        return _publicClient ??= PkiHttpHelpers.CreateSafeHttpClient(allowPrivateNetworkResponders: false);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _publicClient?.Dispose();
        _privateClient?.Dispose();
    }
}
