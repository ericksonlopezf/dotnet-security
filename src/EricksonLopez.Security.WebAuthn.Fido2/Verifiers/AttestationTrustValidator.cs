// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Verifiers;

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.Abstractions.Errors;
using Result = global::EricksonLopez.Result.Result;

internal static class AttestationTrustValidator
{
    public static Result ValidateTrustChain(
        X509Certificate2 leafCert,
        IReadOnlyList<byte[]>? x5c,
        IReadOnlyList<X509Certificate2> trustedRoots,
        bool allowUntrusted,
        TimeProvider? timeProvider = null)
    {
        if (allowUntrusted)
        {
            return Result.Success();
        }

        var intermediatesToDispose = new List<X509Certificate2>();
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationTimeIgnored = false;
            chain.ChainPolicy.VerificationTime = (timeProvider ?? TimeProvider.System).GetUtcNow().UtcDateTime;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;

            if (trustedRoots is { Count: > 0 })
            {
                foreach (var root in trustedRoots)
                {
                    chain.ChainPolicy.CustomTrustStore.Add(root);
                }
            }

            if (x5c is not null && x5c.Count > 1)
            {
                for (int i = 1; i < x5c.Count; i++)
                {
                    var intermediate = X509CertificateLoader.LoadCertificate(x5c[i]);
                    intermediatesToDispose.Add(intermediate);
                    chain.ChainPolicy.ExtraStore.Add(intermediate);
                }
            }

            var chainValid = chain.Build(leafCert);
            if (!chainValid)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.Attestation.UntrustedRoot",
                    "Attestation certificate chain could not be validated against a trusted root anchor. Untrusted self-signed certificates are rejected."));
            }

            return Result.Success();
        }
        finally
        {
            foreach (var cert in intermediatesToDispose)
            {
                cert.Dispose();
            }
        }
    }
}
