// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Tests.Fixtures;
using Xunit;

public sealed class Wave2CoverageCompletionTests : IClassFixture<PkiTestCertificatesFixture>
{
    private readonly PkiTestCertificatesFixture _fixture;

    public Wave2CoverageCompletionTests(PkiTestCertificatesFixture fixture)
    {
        _fixture = fixture ?? throw new ArgumentNullException(nameof(fixture));
    }

    [Fact]
    public void ValidateCertificate_UntrustedChainWithRequiredEku_ReturnsChainInvalidInsteadOfEkuMismatch()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=UntrustedWithEkuPolicy", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1",
            RequiredExtendedKeyUsages = { " ", "1.3.6.1.5.5.7.3.2" }
        };

        var result = validator.ValidateCertificate(cert, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().Contain("UntrustedRoot");
    }

    [Fact]
    public void ValidateCertificate_NullEntriesInTrustAnchorsAndIntermediates_AreSafelyIgnored()
    {
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { null!, _fixture.RootCert },
            IntermediateCertificates = [null!]
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeTrue();
        _fixture.LeafWithKey.Handle.Should().NotBe(IntPtr.Zero);
    }

    [Fact]
    public void CertificateValidationOptions_ExactBoundariesAndExceptionMessages_AreEnforced()
    {
        var opt = new CertificateValidationOptions
        {
            MinimumRsaKeySize = CertificateValidationOptions.AbsoluteMinimumRsaKeySizeBits,
            MinimumEcdsaKeySize = CertificateValidationOptions.AbsoluteMinimumEcdsaKeySizeBits,
            UrlRetrievalTimeout = CertificateValidationOptions.MaxUrlRetrievalTimeout
        };

        opt.MinimumRsaKeySize.Should().Be(2048);
        opt.MinimumEcdsaKeySize.Should().Be(256);
        opt.UrlRetrievalTimeout.Should().Be(TimeSpan.FromSeconds(30));

        Action badRsa = () => opt.MinimumRsaKeySize = 2047;
        badRsa.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*2048*");

        Action badEcdsa = () => opt.MinimumEcdsaKeySize = 255;
        badEcdsa.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*256*");

        Action zeroTimeout = () => opt.UrlRetrievalTimeout = TimeSpan.Zero;
        zeroTimeout.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*30 seconds*");

        Action highTimeout = () => opt.UrlRetrievalTimeout = TimeSpan.FromSeconds(31);
        highTimeout.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*30 seconds*");
    }

    [Fact]
    public void ValidateCertificate_CustomHigherKeySizeThresholds_AndJoinedEkuError_AndSystemTrustMode_AreVerified()
    {
        var validator = new CertificateChainValidator();

        // 1. Custom MinimumRsaKeySize = 4096 rejects 2048-bit leaf (kills Math.Max -> Math.Min)
        var strictRsaOpts = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            MinimumRsaKeySize = 4096
        };
        var rsaRes = validator.ValidateCertificate(_fixture.LeafWithKey, strictRsaOpts);
        rsaRes.IsFailure.Should().BeTrue();
        rsaRes.Error.Code.Should().Be("Pki.WeakKeySize");

        // 2. Multiple missing EKUs produce comma-joined OID list in error description
        using var ecdsaRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaReq = new CertificateRequest("CN=EcdsaP256Test", ecdsaRootKey, HashAlgorithmName.SHA256);
        ecdsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ecdsaReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, false));
        using var ecdsaCert = ecdsaReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(5));

        var ekuOpts = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { ecdsaCert },
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1",
            RequiredExtendedKeyUsages = { "1.3.6.1.5.5.7.3.2" }
        };
        var ekuRes = validator.ValidateCertificate(ecdsaCert, ekuOpts);
        ekuRes.IsFailure.Should().BeTrue();
        ekuRes.Error.Code.Should().Be("Pki.CertificateEkuMismatch");
        ekuRes.Error.Description.Should().Contain("1.3.6.1.5.5.7.3.1, 1.3.6.1.5.5.7.3.2");

        // 3. Custom MinimumEcdsaKeySize = 384 rejects P-256 leaf
        var strictEcdsaOpts = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { ecdsaCert },
            MinimumEcdsaKeySize = 384
        };
        var ecdsaRes = validator.ValidateCertificate(ecdsaCert, strictEcdsaOpts);
        ecdsaRes.IsFailure.Should().BeTrue();
        ecdsaRes.Error.Code.Should().Be("Pki.WeakKeySize");

        // 4. Empty CustomTrustAnchors uses OS System trust (validates an existing RSA>=2048 SHA-256 OS root cert)
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        var now = DateTime.UtcNow;
        X509Certificate2? osRoot = null;
        foreach (var candidate in store.Certificates)
        {
            using var pubRsa = candidate.GetRSAPublicKey();
            if (pubRsa is not null && pubRsa.KeySize >= 2048 &&
                !CertificateChainValidator.IsProhibitedWeakSignatureOid(candidate.SignatureAlgorithm.Value) &&
                candidate.NotBefore.ToUniversalTime() < now &&
                candidate.NotAfter.ToUniversalTime() > now.AddDays(1))
            {
                osRoot = candidate;
                break;
            }
        }

        if (osRoot is not null)
        {
            var sysRes = validator.ValidateCertificate(osRoot, new CertificateValidationOptions
            {
                RevocationMode = X509RevocationMode.NoCheck
            });
            sysRes.IsSuccess.Should().BeTrue();
        }
    }
}
