// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using Microsoft.Extensions.Options;

/// <summary>
/// Default implementation of <see cref="IAttestationTrustStore"/> using roots configured in <see cref="WebAuthnOptions"/>.
/// </summary>
public sealed class DefaultAttestationTrustStore : IAttestationTrustStore
{
    private readonly IOptions<WebAuthnOptions> _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultAttestationTrustStore"/> class.
    /// </summary>
    /// <param name="options">The WebAuthn options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public DefaultAttestationTrustStore(IOptions<WebAuthnOptions> options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <inheritdoc />
    public IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid)
    {
        return _options.Value.AttestationRootCertificates?.ToList() ?? (IReadOnlyList<X509Certificate2>)Array.Empty<X509Certificate2>();
    }
}
