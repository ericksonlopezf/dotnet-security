// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Tests.Fixtures;
using Xunit;

public sealed class CertificateChainValidatorTests : IClassFixture<PkiTestCertificatesFixture>
{
    private readonly PkiTestCertificatesFixture _fixture;

    public CertificateChainValidatorTests(PkiTestCertificatesFixture fixture)
    {
        _fixture = fixture ?? throw new ArgumentNullException(nameof(fixture));
    }

    [Fact]
    public void ValidateCertificate_WithCustomTrustAnchor_ReturnsSuccess()
    {
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            RevocationFlag = X509RevocationFlag.EntireChain,
            CustomTrustAnchors = { _fixture.RootCert }
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeTrue();
    }

    [Fact]
    public void ValidateCertificate_CustomTrustIsolation_RejectsCertIssuedByDifferentRootCA_SEC_085()
    {
        using var rogueRootRsa = RSA.Create(2048);
        var rogueRootReq = new CertificateRequest("CN=RogueRootCA", rogueRootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rogueRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rogueRootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var now = DateTimeOffset.UtcNow;
        using var rogueRoot = rogueRootReq.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(1));

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=RogueLeaf", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var rogueLeaf = leafReq.Create(rogueRoot, now.AddMinutes(-5), now.AddMonths(6), [1, 2, 3, 4]);

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert }
        };

        var result = validator.ValidateCertificate(rogueLeaf, options);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().ContainAny("UntrustedRoot", "PartialChain");
    }

    [Fact]
    public void ValidateCertificate_UntrustedRootWithoutAnchor_ReturnsUnauthorized()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=UntrustedSelfSigned", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck
        };

        var result = validator.ValidateCertificate(cert, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().StartWith("X.509 certificate chain validation failed:");
        result.Error.Description.Should().Contain("UntrustedRoot");
    }

    [Fact]
    public void ValidateCertificate_NullCertificate_ThrowsArgumentNullException()
    {
        var validator = new CertificateChainValidator();
        var act = () => validator.ValidateCertificate(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void ValidateCertificate_DefaultOptions_HandlesEvaluation()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=UntrustedDefaultOptions", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var validator = new CertificateChainValidator();
        var result = validator.ValidateCertificate(cert, options: null);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().StartWith("X.509 certificate chain validation failed:");
        result.Error.Description.Should().Contain("UntrustedRoot");
    }

    [Fact]
    public void ValidateCertificate_RevocationCheckingEnabledWithoutCrlOrOcsp_FailsClosed_SEC_086()
    {
        // _fixture.LeafWithKey has no reachable CRL/OCSP endpoint; Online revocation checking MUST fail closed
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.EndCertificateOnly,
            CustomTrustAnchors = { _fixture.RootCert }
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
    }

    [Fact]
    public void ValidateCertificate_ExpiredCertificate_ReturnsFailureWithDetails()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=ExpiredCert", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddYears(-1));

        var validator = new CertificateChainValidator();
        var result = validator.ValidateCertificate(cert);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().StartWith("X.509 certificate chain validation failed:");
        result.Error.Description.Should().Contain("NotTimeValid");
    }

    [Fact]
    public void ValidateCertificate_WithCustomTimeProvider_EnforcesVerificationTime()
    {
        var futureTime = new FixedTimeProvider(DateTimeOffset.UtcNow.AddYears(10));
        var validator = new CertificateChainValidator(futureTime);
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert }
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().Contain("NotTimeValid");
    }

    [Fact]
    public void ValidateCertificate_UntrustedAndExpired_ReturnsMultipleErrorsJoinedWithSemicolon()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=UntrustedAndExpired", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-3), DateTimeOffset.UtcNow.AddYears(-2));

        var validator = new CertificateChainValidator();
        var result = validator.ValidateCertificate(cert);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        result.Error.Description.Should().StartWith("X.509 certificate chain validation failed:");
        result.Error.Description.Should().Contain("; ");
        result.Error.Description.Should().Contain("UntrustedRoot");
        result.Error.Description.Should().Contain("NotTimeValid");
    }

    [Fact]
    public void ValidateCertificate_WithMatchingHostName_ReturnsSuccess()
    {
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            ExpectedHostName = "LeafClient"
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void ValidateCertificate_WithMismatchedHostName_ReturnsUnauthorized()
    {
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            ExpectedHostName = "mismatched.example.com"
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateHostnameMismatch");
    }

    [Fact]
    public void ValidateCertificate_WithMissingRequiredEku_ReturnsUnauthorized()
    {
        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1"
        };

        var result = validator.ValidateCertificate(_fixture.LeafWithKey, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateEkuMismatch");
    }

    [Fact]
    public void ValidateCertificate_WithMatchingRequiredEku_ReturnsSuccess()
    {
        const string serverAuthOid = "1.3.6.1.5.5.7.3.1";
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=LeafClientWithEku", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var ekuCollection = new OidCollection { new Oid(serverAuthOid) };
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuCollection, false));

        var serial = new byte[8];
        RandomNumberGenerator.Fill(serial);
        var now = DateTimeOffset.UtcNow;
        using var cert = req.Create(_fixture.RootCert, now.AddMinutes(-5), now.AddYears(1), serial);
        using var certWithKey = cert.CopyWithPrivateKey(rsa);

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            RequiredExtendedKeyUsageOid = serverAuthOid,
            RequiredExtendedKeyUsages = { serverAuthOid }
        };

        var result = validator.ValidateCertificate(certWithKey, options);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeTrue();
    }

    [Fact]
    public void ValidateCertificate_WithMismatchedEkuOid_ReturnsUnauthorized()
    {
        const string clientAuthOid = "1.3.6.1.5.5.7.3.2";
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=LeafClientWithClientEku", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var ekuCollection = new OidCollection { new Oid(clientAuthOid) };
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuCollection, false));

        var serial = new byte[8];
        RandomNumberGenerator.Fill(serial);
        var now = DateTimeOffset.UtcNow;
        using var cert = req.Create(_fixture.RootCert, now.AddMinutes(-5), now.AddYears(1), serial);
        using var certWithKey = cert.CopyWithPrivateKey(rsa);

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert },
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1"
        };

        var result = validator.ValidateCertificate(certWithKey, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CertificateEkuMismatch");
        result.Error.Description.Should().Contain("1.3.6.1.5.5.7.3.1");
    }

    [Fact]
    public void ValidateCertificate_ThreeTierChain_WithIntermediateStore_And_ApplicationPolicyConstraint()
    {
        const string serverAuthOid = "1.3.6.1.5.5.7.3.1";
        const string clientAuthOid = "1.3.6.1.5.5.7.3.2";
        var now = DateTimeOffset.UtcNow;

        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=ThreeTierRootCA", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 2, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var rootCert = rootReq.CreateSelfSigned(now.AddMinutes(-10), now.AddYears(5));

        using var interRsa = RSA.Create(2048);
        var interReq = new CertificateRequest("CN=ClientOnlyIntermediateCA", interRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        interReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(clientAuthOid) }, true));
        using var interRaw = interReq.Create(rootCert, now.AddMinutes(-5), now.AddYears(3), [10, 20, 30, 40]);
        using var interWithKey = interRaw.CopyWithPrivateKey(interRsa);

        using var validClientLeafRsa = RSA.Create(2048);
        var validLeafReq = new CertificateRequest("CN=ValidClientLeaf", validClientLeafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        validLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        validLeafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        validLeafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(clientAuthOid) }, false));
        using var validClientLeaf = validLeafReq.Create(interWithKey, now.AddMinutes(-2), now.AddYears(1), [11, 22, 33, 44]);

        var validator = new CertificateChainValidator();

        // 1. Missing intermediate with DisableCertificateDownloads = true -> PartialChain failure
        var missingInterResult = validator.ValidateCertificate(validClientLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { rootCert }
        });
        missingInterResult.IsFailure.Should().BeTrue();
        missingInterResult.Error.Code.Should().Be("Pki.CertificateChainInvalid");

        // 2. Supplied IntermediateCertificates + matching ClientAuth EKU -> Success
        var validResult = validator.ValidateCertificate(validClientLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { rootCert },
            IntermediateCertificates = [interRaw],
            RequiredExtendedKeyUsages = { clientAuthOid }
        });
        validResult.IsSuccess.Should().BeTrue();

        // 3. Rogue ServerAuth leaf issued by ClientAuth-constrained intermediate CA -> Rejected by ApplicationPolicy!
        using var rogueLeafRsa = RSA.Create(2048);
        var rogueLeafReq = new CertificateRequest("CN=RogueServerLeaf", rogueLeafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rogueLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        rogueLeafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(serverAuthOid) }, false));
        using var rogueServerLeaf = rogueLeafReq.Create(interWithKey, now.AddMinutes(-2), now.AddYears(1), [55, 66, 77, 88]);

        var constrainedResult = validator.ValidateCertificate(rogueServerLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { rootCert },
            IntermediateCertificates = [interRaw],
            RequiredExtendedKeyUsages = { serverAuthOid }
        });
        constrainedResult.IsFailure.Should().BeTrue();
        constrainedResult.Error.Code.Should().Be("Pki.CertificateEkuMismatch");
    }

    [Fact]
    public void ValidateCertificate_Weak1024BitRsaKey_RejectedWithWeakKeySize_SEC_086()
    {
        using var weakRsa = RSA.Create(1024);
        var req = new CertificateRequest("CN=Weak1024RsaLeaf", weakRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var now = DateTimeOffset.UtcNow;
        using var weakCert = req.Create(_fixture.RootCert, now.AddMinutes(-5), now.AddYears(1), [9, 8, 7, 6]);

        var validator = new CertificateChainValidator();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert }
        };

        var result = validator.ValidateCertificate(weakCert, options);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.WeakKeySize");
        result.Error.Description.Should().Contain("1024");
    }

    [Fact]
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Adversarial test verifying SHA-1 signed X.509 certificates are rejected.")]
    public void ValidateCertificate_Sha1SignedRsaAndEcdsaCertificates_RejectedWithWeakSignatureAlgorithm_SEC_086()
    {
        var now = DateTimeOffset.UtcNow;

        // 1. RSA-2048 leaf signed with SHA-1 (OID 1.2.840.113549.1.1.5)
        using var rsa2048 = RSA.Create(2048);
        using var rootRsaKey = _fixture.RootCert.GetRSAPrivateKey()!;
        var sha1RsaReq = new CertificateRequest(new X500DistinguishedName("CN=WeakSha1RsaLeaf"), rsa2048, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        sha1RsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var sha1RsaLeaf = sha1RsaReq.Create(
            _fixture.RootCert.SubjectName,
            LegacySha1TestSignatureGenerator.ForRsa(rootRsaKey),
            now.AddMinutes(-5),
            now.AddYears(1),
            [1, 3, 5, 7]);

        var validator = new CertificateChainValidator();
        var rsaResult = validator.ValidateCertificate(sha1RsaLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert }
        });
        rsaResult.IsFailure.Should().BeTrue();
        // Either rejected by OS X509Chain or by ValidateCertificateCryptographicPolicy (never accepted!)
        rsaResult.Error.Code.Should().BeOneOf("Pki.WeakSignatureAlgorithm", "Pki.CertificateChainInvalid");
        CertificateChainValidator.ValidateCertificateCryptographicPolicy(sha1RsaLeaf, new CertificateValidationOptions())!
            .Code.Should().Be("Pki.WeakSignatureAlgorithm");

        // 2. ECDSA P-256 chain (valid SHA-256, weak key size vs P-384 policy, and SHA-1 signature OID 1.2.840.10045.4.1)
        using var ecRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecRootReq = new CertificateRequest("CN=EcdsaRootCA", ecRootKey, HashAlgorithmName.SHA256);
        ecRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ecRootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ecRoot = ecRootReq.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(2));

        using var ecLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecValidReq = new CertificateRequest("CN=ValidEcdsaLeaf", ecLeafKey, HashAlgorithmName.SHA256);
        ecValidReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var ecValidLeaf = ecValidReq.Create(ecRoot, now.AddMinutes(-5), now.AddYears(1), [2, 4, 6, 8]);

        // Valid ECDSA P-256 chain succeeds under 256-bit minimum
        validator.ValidateCertificate(ecValidLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { ecRoot },
            MinimumEcdsaKeySize = 256
        }).IsSuccess.Should().BeTrue();

        // Same ECDSA P-256 leaf rejected when MinimumEcdsaKeySize = 384
        var ecWeakPolicyResult = validator.ValidateCertificate(ecValidLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { ecRoot },
            MinimumEcdsaKeySize = 384
        });
        ecWeakPolicyResult.IsFailure.Should().BeTrue();
        ecWeakPolicyResult.Error.Code.Should().Be("Pki.WeakKeySize");

        // ECDSA P-256 leaf signed with SHA-1 (ecdsa-with-SHA1 = 1.2.840.10045.4.1)
        var ecSha1Req = new CertificateRequest(new X500DistinguishedName("CN=WeakSha1EcdsaLeaf"), ecLeafKey, HashAlgorithmName.SHA256);
        ecSha1Req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var ecSha1Leaf = ecSha1Req.Create(
            ecRoot.SubjectName,
            LegacySha1TestSignatureGenerator.ForEcdsa(ecRootKey),
            now.AddMinutes(-5),
            now.AddYears(1),
            [3, 6, 9, 12]);
        CertificateChainValidator.ValidateCertificateCryptographicPolicy(ecSha1Leaf, new CertificateValidationOptions())!
            .Code.Should().Be("Pki.WeakSignatureAlgorithm");
    }

    [Fact]
    public void ValidateCertificate_DsaPublicKeyAndAllWeakSignatureOids_AreRejected_SEC_086()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootRsa = _fixture.RootCert.GetRSAPrivateKey()!;
        var dsaPublicKey = new PublicKey(
            new Oid("1.2.840.10040.4.1"),
            new AsnEncodedData([0x05, 0x00]),
            new AsnEncodedData([0x02, 0x01, 0x01]));

        var dsaReq = new CertificateRequest(new X500DistinguishedName("CN=LegacyDsaCert"), dsaPublicKey, HashAlgorithmName.SHA256);
        dsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var dsaLeaf = dsaReq.Create(
            _fixture.RootCert.SubjectName,
            X509SignatureGenerator.CreateForRSA(rootRsa, RSASignaturePadding.Pkcs1),
            now.AddMinutes(-5),
            now.AddYears(1),
            [4, 3, 2, 1]);

        var cryptoErr = CertificateChainValidator.ValidateCertificateCryptographicPolicy(dsaLeaf, new CertificateValidationOptions());
        cryptoErr.Should().NotBeNull();
        cryptoErr!.Code.Should().Be("Pki.UnsupportedKeyAlgorithm");

        var validator = new CertificateChainValidator();
        var chainRes = validator.ValidateCertificate(dsaLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = { _fixture.RootCert }
        });
        chainRes.IsFailure.Should().BeTrue();
        chainRes.Error.Code.Should().BeOneOf("Pki.UnsupportedKeyAlgorithm", "Pki.CertificateChainInvalid");
        chainRes.Error.Description.Should().NotBeNullOrWhiteSpace();

        // Verify all prohibited signature OIDs are recognized
        string[] prohibitedOids =
        [
            "1.2.840.113549.1.1.2",
            "1.2.840.113549.1.1.3",
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.3.14.3.2.29",
            "1.2.840.10045.4.1",
            "1.2.840.10040.4.3",
            "1.3.14.3.2.27"
        ];

        foreach (var oid in prohibitedOids)
        {
            CertificateChainValidator.IsProhibitedWeakSignatureOid(oid).Should().BeTrue($"OID {oid} must be prohibited");
        }

        CertificateChainValidator.IsProhibitedWeakSignatureOid("1.2.840.113549.1.1.11").Should().BeFalse("sha256WithRSAEncryption must be allowed");
    }

    private sealed class FixedTimeProvider : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedTimeProvider(DateTimeOffset now) => _now = now;

        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class LegacySha1TestSignatureGenerator : X509SignatureGenerator
    {
        private readonly PublicKey _publicKey;
        private readonly byte[] _algorithmIdentifierDer;
        private readonly Func<byte[], byte[]> _signer;

        private LegacySha1TestSignatureGenerator(PublicKey publicKey, byte[] algorithmIdentifierDer, Func<byte[], byte[]> signer)
        {
            _publicKey = publicKey;
            _algorithmIdentifierDer = algorithmIdentifierDer;
            _signer = signer;
        }

        [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Synthetic SHA-1 X.509 test certificate generator.")]
        public static LegacySha1TestSignatureGenerator ForRsa(RSA rsa)
        {
            var inner = CreateForRSA(rsa, RSASignaturePadding.Pkcs1);
            byte[] algId = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00];
            return new LegacySha1TestSignatureGenerator(
                inner.PublicKey,
                algId,
                data => rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
        }

        [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Synthetic SHA-1 X.509 test certificate generator.")]
        public static LegacySha1TestSignatureGenerator ForEcdsa(ECDsa ecdsa)
        {
            var inner = CreateForECDsa(ecdsa);
            byte[] algId = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
            return new LegacySha1TestSignatureGenerator(
                inner.PublicKey,
                algId,
                data => ecdsa.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence));
        }

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => _algorithmIdentifierDer;

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => _signer(data);

        protected override PublicKey BuildPublicKey() => _publicKey;
    }
}
