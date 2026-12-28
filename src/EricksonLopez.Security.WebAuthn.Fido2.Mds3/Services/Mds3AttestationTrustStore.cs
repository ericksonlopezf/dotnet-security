// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using Microsoft.Extensions.Options;

/// <summary>
/// Implements <see cref="IAttestationTrustStore"/> by retrieving trusted root certificates from FIDO MDS3 metadata
/// ONLY after verifying that the authenticator's status reports pass configured disallow-list and certification policies.
/// </summary>
public sealed class Mds3AttestationTrustStore : IAttestationTrustStore, IDisposable
{
    private readonly IMds3MetadataService _mds3Service;
    private readonly IOptions<WebAuthnOptions> _options;
    private readonly IOptions<Mds3Options> _mds3Options;
    private readonly ConcurrentDictionary<string, X509Certificate2> _certificateCache = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="Mds3AttestationTrustStore"/> class.
    /// </summary>
    /// <param name="mds3Service">The MDS3 metadata service.</param>
    /// <param name="options">The WebAuthn configuration options.</param>
    /// <param name="mds3Options">The optional FIDO MDS3 configuration options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="mds3Service"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public Mds3AttestationTrustStore(
        IMds3MetadataService mds3Service,
        IOptions<WebAuthnOptions> options,
        IOptions<Mds3Options>? mds3Options = null)
    {
        _mds3Service = mds3Service ?? throw new ArgumentNullException(nameof(mds3Service));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _mds3Options = mds3Options ?? Options.Create(new Mds3Options());
    }

    /// <summary>
    /// Resolves trusted attestation root certificates for the specified attestation format and optional AAGUID after evaluating MDS3 status policies.
    /// </summary>
    /// <remarks>
    /// Fails closed by returning an empty list whenever the authenticator status fails configured policy checks, MDS3 metadata
    /// retrieval fails, or an unexpected exception occurs.
    /// </remarks>
    /// <param name="format">The WebAuthn attestation statement format identifier.</param>
    /// <param name="aaguid">The optional authenticator AAGUID, or <see langword="null"/> for FIDO U2F authenticators.</param>
    /// <returns>
    /// A read-only list of trusted <see cref="X509Certificate2"/> root certificates, or an empty list if none apply or validation fails closed.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="Mds3AttestationTrustStore"/> instance has been disposed.</exception>
    public IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var mdsOpts = _mds3Options.Value;

        if (!aaguid.HasValue || aaguid.Value == Guid.Empty)
        {
            if (!mdsOpts.AllowUnknownAuthenticators || mdsOpts.RequireFidoCertified)
            {
                return Array.Empty<X509Certificate2>();
            }

            return GetConfiguredGlobalRoots();
        }

        try
        {
            var metaResult = _mds3Service.GetMetadataAsync(aaguid.Value).ConfigureAwait(false).GetAwaiter().GetResult();
            if (metaResult.IsSuccess)
            {
                var metadata = metaResult.Value;

                // Evaluate StatusReports in chronological/effective order BEFORE trusting any attestation root certificate!
                var statusCheck = HttpMds3MetadataService.EvaluateAuthenticatorStatus(metadata, mdsOpts);
                if (statusCheck.IsFailure)
                {
                    return Array.Empty<X509Certificate2>();
                }

                // Also consult IMds3MetadataService.ValidateAuthenticatorStatusAsync in case a custom service enforces additional policies
                var serviceStatusCheck = _mds3Service.ValidateAuthenticatorStatusAsync(aaguid.Value).ConfigureAwait(false).GetAwaiter().GetResult();
                if (serviceStatusCheck.IsFailure)
                {
                    return Array.Empty<X509Certificate2>();
                }

                var roots = new List<X509Certificate2>();
                if (metadata.AttestationRootCertificates is { Count: > 0 })
                {
                    foreach (var certBytes in metadata.AttestationRootCertificates)
                    {
                        if (certBytes is null || certBytes.Length == 0)
                        {
                            continue;
                        }

                        var cached = TryGetOrLoadCertificate(certBytes);
                        if (cached is not null)
                        {
                            roots.Add(cached);
                        }
                    }
                }

                if (_options.Value.AttestationRootCertificates is { Count: > 0 })
                {
                    roots.AddRange(_options.Value.AttestationRootCertificates);
                }

                return roots;
            }

            // Metadata entry not found or MDS3 verification failed: consult ValidateAuthenticatorStatusAsync to fail closed
            var fallbackStatus = _mds3Service.ValidateAuthenticatorStatusAsync(aaguid.Value).ConfigureAwait(false).GetAwaiter().GetResult();
            if (fallbackStatus.IsFailure || !mdsOpts.AllowUnknownAuthenticators || mdsOpts.RequireFidoCertified)
            {
                return Array.Empty<X509Certificate2>();
            }

            return GetConfiguredGlobalRoots();
        }
        catch
        {
            // Fail closed on any unexpected MDS3 exception rather than falling back to unverified roots
            return Array.Empty<X509Certificate2>();
        }
    }

    private IReadOnlyList<X509Certificate2> GetConfiguredGlobalRoots()
    {
        if (_options.Value.AttestationRootCertificates is { Count: > 0 } configured)
        {
            var list = new List<X509Certificate2>(configured.Count);
            list.AddRange(configured);
            return list;
        }

        return Array.Empty<X509Certificate2>();
    }

    private X509Certificate2? TryGetOrLoadCertificate(byte[] certBytes)
    {
        var key = Convert.ToHexString(SHA256.HashData(certBytes));
        if (_certificateCache.TryGetValue(key, out var existing))
        {
            return existing;
        }

        try
        {
            var loaded = X509CertificateLoader.LoadCertificate(certBytes);
            if (_certificateCache.TryAdd(key, loaded))
            {
                return loaded;
            }

            loaded.Dispose();
            return _certificateCache.TryGetValue(key, out var winner) ? winner : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Releases all cached <see cref="X509Certificate2"/> instances loaded from MDS3 metadata.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            foreach (var kvp in _certificateCache)
            {
                if (_certificateCache.TryRemove(kvp.Key, out var cert))
                {
                    cert.Dispose();
                }
            }
        }
    }
}
