// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.AspNetCore.DPoP;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

public sealed class DPoPProofValidationTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public ManualTimeProvider(DateTimeOffset initialUtcNow)
        {
            _utcNow = initialUtcNow;
        }

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static (string ProofJwt, string JwkThumbprint) CreateRsaProof(
        RSA rsa,
        string alg,
        string htm,
        string htu,
        long iat,
        string? jti,
        string? rawAccessToken,
        string typ = "dpop+jwt",
        string? extraPrivateJwkField = null,
        string? overrideAth = null,
        bool omitAth = false)
    {
        var pubParams = rsa.ExportParameters(includePrivateParameters: false);
        var nB64 = Base64UrlEncode(pubParams.Modulus!);
        var eB64 = Base64UrlEncode(pubParams.Exponent!);

        var jwkDict = new Dictionary<string, object?>
        {
            ["kty"] = "RSA",
            ["n"] = nB64,
            ["e"] = eB64
        };
        if (extraPrivateJwkField is not null)
        {
            jwkDict[extraPrivateJwkField] = "forbidden-secret-material";
        }

        var pubJwkJson = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["n"] = nB64,
            ["e"] = eB64
        });
        DPoPProofValidator.TryComputeJwkThumbprint(pubJwkJson, out var jkt);

        var headerJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["typ"] = typ,
            ["alg"] = alg,
            ["jwk"] = jwkDict
        });

        var payloadDict = new Dictionary<string, object?>
        {
            ["htm"] = htm,
            ["htu"] = htu,
            ["iat"] = iat
        };
        if (jti is not null)
        {
            payloadDict["jti"] = jti;
        }

        if (!omitAth)
        {
            if (overrideAth is not null)
            {
                payloadDict["ath"] = overrideAth;
            }
            else if (!string.IsNullOrEmpty(rawAccessToken))
            {
                payloadDict["ath"] = DPoPProofValidator.ComputeAccessTokenHash(rawAccessToken);
            }
        }

        var payloadJson = JsonSerializer.Serialize(payloadDict);
        var signingInput = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson))}.{Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson))}";

        var (hashAlg, padding) = alg switch
        {
            "RS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "RS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            "RS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            "PS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            "PS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
            "PS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
            _ => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
        };

        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), hashAlg, padding);
        return ($"{signingInput}.{Base64UrlEncode(sig)}", jkt);
    }

    private static (string ProofJwt, string JwkThumbprint) CreateEcProof(
        ECDsa ecdsa,
        string alg,
        string crv,
        string htm,
        string htu,
        long iat,
        string jti,
        string rawAccessToken)
    {
        var pubParams = ecdsa.ExportParameters(includePrivateParameters: false);
        var xB64 = Base64UrlEncode(pubParams.Q.X!);
        var yB64 = Base64UrlEncode(pubParams.Q.Y!);

        var pubJwkJson = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["kty"] = "EC",
            ["crv"] = crv,
            ["x"] = xB64,
            ["y"] = yB64
        });
        DPoPProofValidator.TryComputeJwkThumbprint(pubJwkJson, out var jkt).Should().BeTrue();

        var headerJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["typ"] = "DPoP+JWT", // test ASCII case-insensitivity
            ["alg"] = alg,
            ["jwk"] = new Dictionary<string, string>
            {
                ["kty"] = "EC",
                ["crv"] = crv,
                ["x"] = xB64,
                ["y"] = yB64
            }
        });

        var payloadJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["htm"] = htm,
            ["htu"] = htu,
            ["iat"] = iat,
            ["jti"] = jti,
            ["ath"] = DPoPProofValidator.ComputeAccessTokenHash(rawAccessToken)
        });

        var signingInput = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson))}.{Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson))}";
        var hashAlg = alg switch
        {
            "ES256" => HashAlgorithmName.SHA256,
            "ES384" => HashAlgorithmName.SHA384,
            "ES512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256
        };

        var sig = ecdsa.SignData(
            Encoding.ASCII.GetBytes(signingInput),
            hashAlg,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return ($"{signingInput}.{Base64UrlEncode(sig)}", jkt);
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    public async Task ValidateAsync_AllSupportedRsaAlgorithms_Succeed(string alg)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var replayStore = new InMemoryDPoPReplayStore(100, clock);
        var validator = new DPoPProofValidator(replayStore, Options.Create(new DPoPValidationOptions()), clock);

        using var rsa = RSA.Create(2048);
        const string accessToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.sig";
        var (proof, jkt) = CreateRsaProof(
            rsa,
            alg,
            "POST",
            "https://api.example.com/api/v1/orders",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            $"jti-{alg}",
            accessToken);

        var result = await validator.ValidateAsync(new DPoPProofValidationRequest(
            ProofJwt: proof,
            HttpMethod: "POST",
            HttpUri: "https://api.example.com/api/v1/orders",
            ExpectedKeyThumbprint: jkt,
            RawAccessToken: accessToken));

        result.IsValid.Should().BeTrue();
        result.FailureReason.Should().Be(DPoPFailureReason.None);
        result.Jti.Should().Be($"jti-{alg}");
        result.JwkThumbprint.Should().Be(jkt);
    }

    [Theory]
    [InlineData("ES256", "P-256")]
    [InlineData("ES384", "P-384")]
    [InlineData("ES512", "P-521")]
    public async Task ValidateAsync_AllSupportedEcdsaCurves_Succeed(string alg, string crv)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var replayStore = new InMemoryDPoPReplayStore(100, clock);
        var validator = new DPoPProofValidator(replayStore, Options.Create(new DPoPValidationOptions()), clock);

        var curve = crv switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521
        };

        using var ecdsa = ECDsa.Create(curve);
        const string accessToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTIifQ.sig";
        var (proof, jkt) = CreateEcProof(
            ecdsa,
            alg,
            crv,
            "GET",
            "https://api.example.com/api/v1/profile",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            $"jti-{alg}",
            accessToken);

        var result = await validator.ValidateAsync(new DPoPProofValidationRequest(
            ProofJwt: proof,
            HttpMethod: "GET",
            HttpUri: "https://api.example.com/api/v1/profile",
            ExpectedKeyThumbprint: jkt,
            RawAccessToken: accessToken));

        result.IsValid.Should().BeTrue();
        result.JwkThumbprint.Should().Be(jkt);
    }

    [Theory]
    [InlineData("d")]
    [InlineData("p")]
    [InlineData("q")]
    [InlineData("dp")]
    [InlineData("dq")]
    [InlineData("qi")]
    [InlineData("oth")]
    [InlineData("k")]
    public async Task ValidateAsync_JwkContainingPrivateOrSymmetricParameters_RejectsStrictly(string forbiddenField)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(100, clock), null, clock);

        using var rsa = RSA.Create(2048);
        const string accessToken = "token-abc-123";
        var (proof, jkt) = CreateRsaProof(
            rsa,
            "RS256",
            "POST",
            "https://api.example.com/v1/resource",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-priv-1",
            accessToken,
            extraPrivateJwkField: forbiddenField);

        var result = await validator.ValidateAsync(new DPoPProofValidationRequest(
            proof,
            "POST",
            "https://api.example.com/v1/resource",
            jkt,
            accessToken));

        result.IsValid.Should().BeFalse();
        result.FailureReason.Should().Be(DPoPFailureReason.PrivateKeyMaterialInJwk);

        // TryComputeJwkThumbprint also rejects JWKs with private fields
        DPoPProofValidator.TryComputeJwkThumbprint(
            $"{{\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\",\"{forbiddenField}\":\"secret\"}}",
            out _).Should().BeFalse();
    }

    [Theory]
    [InlineData("none")]
    [InlineData("NONE")]
    [InlineData("HS256")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    [InlineData("EdDSA")]
    public async Task ValidateAsync_DisallowedSymmetricOrNoneAlgorithms_RejectsStrictly(string badAlg)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(100, clock), null, clock);

        using var rsa = RSA.Create(2048);
        var (proof, jkt) = CreateRsaProof(
            rsa,
            badAlg,
            "GET",
            "https://api.example.com/v1/items",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-bad-alg",
            "tok-1");

        var result = await validator.ValidateAsync(new DPoPProofValidationRequest(
            proof,
            "GET",
            "https://api.example.com/v1/items",
            jkt,
            "tok-1"));

        result.IsValid.Should().BeFalse();
        result.FailureReason.Should().Be(DPoPFailureReason.UnsupportedAlgorithm);
    }

    [Fact]
    public async Task ValidateAsync_EnforcesPreSignatureJktMatchRsaKeyBoundsAndTypHeader()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new DPoPValidationOptions
        {
            MinimumRsaKeySizeBits = 2048,
            MaximumRsaKeySizeBits = 4096
        });
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(100, clock), options, clock);

        using var validRsa = RSA.Create(2048);
        var (wrongTypProof, validJkt) = CreateRsaProof(
            validRsa,
            "RS256",
            "GET",
            "https://api.example.com/v1/a",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-typ",
            "tok-1",
            typ: "JWT");

        (await validator.ValidateAsync(new DPoPProofValidationRequest(wrongTypProof, "GET", "https://api.example.com/v1/a", validJkt, "tok-1")))
            .FailureReason.Should().Be(DPoPFailureReason.InvalidTypHeader);

        // Pre-signature thumbprint mismatch returns KeyThumbprintMismatch (WWW-Authenticate: invalid_token)
        // even when the signature bytes are completely corrupted (proving jkt is checked BEFORE RSA.VerifyData!)
        var (validProof, _) = CreateRsaProof(
            validRsa,
            "RS256",
            "GET",
            "https://api.example.com/v1/a",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-mismatch",
            "tok-1");
        var corruptedSigProof = validProof[..^6] + "AAAAAA";

        var mismatchResult = await validator.ValidateAsync(new DPoPProofValidationRequest(
            corruptedSigProof,
            "GET",
            "https://api.example.com/v1/a",
            ExpectedKeyThumbprint: "different-jkt-thumbprint-value-0000000000000",
            RawAccessToken: "tok-1"));

        mismatchResult.IsValid.Should().BeFalse();
        mismatchResult.FailureReason.Should().Be(DPoPFailureReason.KeyThumbprintMismatch);
        mismatchResult.WwwAuthenticateError.Should().Be("invalid_token");

        // With matching jkt, corrupted signature fails with InvalidSignature
        var badSigResult = await validator.ValidateAsync(new DPoPProofValidationRequest(
            corruptedSigProof,
            "GET",
            "https://api.example.com/v1/a",
            ExpectedKeyThumbprint: validJkt,
            RawAccessToken: "tok-1"));
        badSigResult.FailureReason.Should().Be(DPoPFailureReason.InvalidSignature);

        // RSA 1024-bit (< 2048) rejected before RSA.Create()
        using var weakRsa = RSA.Create(1024);
        var (weakProof, weakJkt) = CreateRsaProof(
            weakRsa,
            "RS256",
            "GET",
            "https://api.example.com/v1/a",
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-weak",
            "tok-1");
        (await validator.ValidateAsync(new DPoPProofValidationRequest(weakProof, "GET", "https://api.example.com/v1/a", weakJkt, "tok-1")))
            .FailureReason.Should().Be(DPoPFailureReason.InvalidKeySize);

        // Oversized synthetic 4104-bit modulus (513 bytes) rejected before RSA.Create() without needing slow 8192-bit keygen
        var hugeModulus = new byte[513];
        hugeModulus[0] = 0x80;
        hugeModulus[^1] = 0x01;
        var nHuge = Base64UrlEncode(hugeModulus);
        var eStd = Base64UrlEncode(new byte[] { 0x01, 0x00, 0x01 });
        var hugeHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(
            $"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{nHuge}\",\"e\":\"{eStd}\"}}}}"));
        var minimalPayload = Base64UrlEncode("{\"htm\":\"GET\"}"u8);
        var fakeSig = Base64UrlEncode(new byte[64]);
        var hugeProof = $"{hugeHeader}.{minimalPayload}.{fakeSig}";

        var hugeResult = await validator.ValidateAsync(new DPoPProofValidationRequest(
            hugeProof,
            "GET",
            "https://api.example.com/v1/a",
            ExpectedKeyThumbprint: "any-jkt",
            RawAccessToken: "tok-1"));
        hugeResult.FailureReason.Should().Be(DPoPFailureReason.InvalidKeySize);
    }

    [Theory]
    [InlineData("/api/v1/transfers")] // path-only strictly rejected!
    [InlineData("http://api.example.com/api/v1/transfers")] // http vs https scheme mismatch!
    [InlineData("https://evil.example.com/api/v1/transfers")] // host mismatch!
    [InlineData("https://api.example.com:8443/api/v1/transfers")] // port mismatch!
    [InlineData("https://api.example.com/api/v1/other")] // path mismatch!
    [InlineData("https://api.example.com/public/../api/v1/transfers")] // dot-segment traversal rejected!
    [InlineData("https://api.example.com/public/%2e%2e/api/v1/transfers")] // SEC-097 percent-encoded .. rejected!
    [InlineData("https://api.example.com/public/%2E./api/v1/transfers")] // SEC-097 mixed-case percent-encoded .. rejected!
    [InlineData("https://api.example.com/api/v1/%2e/transfers")] // SEC-097 percent-encoded . rejected!
    [InlineData("https://api.example.com/api/v1/transfers?currency=USD")] // SEC-097 query in proof htu rejected!
    [InlineData("https://api.example.com/api/v1/transfers#confirm")] // SEC-097 fragment in proof htu rejected!
    [InlineData("https://internal@api.example.com/api/v1/transfers")] // SEC-097 userinfo in proof htu rejected!
    [InlineData("https://@api.example.com/api/v1/transfers")] // SEC-097 empty userinfo '@' rejected!
    [InlineData("https://api.example.com/api%2fv1/transfers")] // SEC-097 encoded slash rejected!
    [InlineData("https://api.example.com/api%5cv1/transfers")] // SEC-097 encoded backslash rejected!
    public async Task ValidateAsync_PathOnlyOrMismatchedSchemeHostPortPathHtu_RejectsStrictly(string adversarialHtu)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(100, clock), null, clock);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (proof, jkt) = CreateEcProof(
            ecdsa,
            "ES256",
            "P-256",
            "POST",
            adversarialHtu,
            clock.GetUtcNow().ToUnixTimeSeconds(),
            "jti-htu-test",
            "tok-xyz");

        var result = await validator.ValidateAsync(new DPoPProofValidationRequest(
            proof,
            "POST",
            "https://api.example.com/api/v1/transfers?currency=USD#confirm",
            jkt,
            "tok-xyz"));

        result.IsValid.Should().BeFalse();
        result.FailureReason.Should().Be(DPoPFailureReason.HttpUriMismatch);
    }

    [Fact]
    public async Task ValidateAsync_HtmIatAthAndJtiBoundaries_EnforcedDeterministically()
    {
        var now = new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(now);
        var replayStore = new InMemoryDPoPReplayStore(100, clock);
        var validator = new DPoPProofValidator(replayStore, Options.Create(new DPoPValidationOptions()), clock);

        using var rsa = RSA.Create(2048);
        const string targetUri = "https://api.example.com/v1/payments";
        const string token = "access-token-999";

        // Wrong HTTP method
        var (wrongMethodProof, jkt) = CreateRsaProof(rsa, "RS256", "GET", targetUri, now.ToUnixTimeSeconds(), "jti-1", token);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(wrongMethodProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.HttpMethodMismatch);

        // Expired iat (331s old > 300s + 30s skew)
        var (expiredProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.AddSeconds(-331).ToUnixTimeSeconds(), "jti-2", token);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(expiredProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.ProofExpiredOrFuture);

        // Future iat beyond 30s skew (+31s)
        var (futureProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.AddSeconds(31).ToUnixTimeSeconds(), "jti-3", token);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(futureProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.ProofExpiredOrFuture);

        // Missing raw access token when RequireAccessTokenHash == true -> fail closed!
        var (validProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.ToUnixTimeSeconds(), "jti-4", token);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(validProof, "POST", targetUri, jkt, RawAccessToken: null)))
            .FailureReason.Should().Be(DPoPFailureReason.MissingAccessToken);

        // Missing ath claim in proof -> fail closed!
        var (noAthProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.ToUnixTimeSeconds(), "jti-5", token, omitAth: true);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(noAthProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.MissingAccessTokenHash);

        // Mismatched ath claim -> fail closed!
        var (badAthProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.ToUnixTimeSeconds(), "jti-6", token, overrideAth: "wrong-ath-digest");
        (await validator.ValidateAsync(new DPoPProofValidationRequest(badAthProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.InvalidAccessTokenHash);

        // Missing jti -> fail closed!
        var (noJtiProof, _) = CreateRsaProof(rsa, "RS256", "POST", targetUri, now.ToUnixTimeSeconds(), null, token);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(noJtiProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.MissingOrInvalidJti);

        // First use of validProof succeeds; second use fails with ReplayDetected!
        (await validator.ValidateAsync(new DPoPProofValidationRequest(validProof, "POST", targetUri, jkt, token))).IsValid.Should().BeTrue();
        (await validator.ValidateAsync(new DPoPProofValidationRequest(validProof, "POST", targetUri, jkt, token)))
            .FailureReason.Should().Be(DPoPFailureReason.ReplayDetected);
    }

    [Fact]
    public async Task InMemoryAndDistributedReplayStores_EnforceBoundedSaturationSweepAndFailClosedOutage()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryDPoPReplayStore(0));

        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));
        var store = new InMemoryDPoPReplayStore(maxEntries: 3, clock);

        (await store.TryAcquireJtiAsync("jti-1", TimeSpan.FromSeconds(60))).Should().BeTrue();
        (await store.TryAcquireJtiAsync("jti-2", TimeSpan.FromSeconds(120))).Should().BeTrue();
        (await store.TryAcquireJtiAsync("jti-3", TimeSpan.FromSeconds(180))).Should().BeTrue();
        store.Count.Should().Be(3);

        // Saturated with 3 unexpired entries -> 4th MUST fail closed without evicting jti-1/2/3!
        (await store.TryAcquireJtiAsync("jti-4", TimeSpan.FromSeconds(60))).Should().BeFalse();
        (await store.TryAcquireJtiAsync("jti-1", TimeSpan.FromSeconds(60))).Should().BeFalse("jti-1 must NOT be evicted while unexpired");

        // Advance clock 61s so only jti-1 expires; now jti-4 sweeps jti-1 and succeeds while jti-2 & jti-3 remain protected!
        clock.Advance(TimeSpan.FromSeconds(61));
        (await store.TryAcquireJtiAsync("jti-4", TimeSpan.FromSeconds(60))).Should().BeTrue();
        (await store.TryAcquireJtiAsync("jti-2", TimeSpan.FromSeconds(60))).Should().BeFalse();
        (await store.TryAcquireJtiAsync("jti-3", TimeSpan.FromSeconds(60))).Should().BeFalse();

        // DistributedCacheDPoPReplayStore cross-node replay & fail-closed on cache outage
        var memDistCache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var distNodeA = new DistributedCacheDPoPReplayStore(memDistCache, clock);
        var distNodeB = new DistributedCacheDPoPReplayStore(memDistCache, clock);

        (await distNodeA.TryAcquireJtiAsync("shared-jti-99", TimeSpan.FromMinutes(5))).Should().BeTrue();
        // Replay on distinct node B hits shared IDistributedCache and rejects!
        (await distNodeB.TryAcquireJtiAsync("shared-jti-99", TimeSpan.FromMinutes(5))).Should().BeFalse();

        // Failing IDistributedCache fails closed (returns false)
        var brokenCache = Substitute.For<IDistributedCache>();
        brokenCache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Throws(new InvalidOperationException("Redis cluster unreachable"));
        var failClosedDist = new DistributedCacheDPoPReplayStore(brokenCache, clock);
        (await failClosedDist.TryAcquireJtiAsync("outage-jti-1", TimeSpan.FromMinutes(5))).Should().BeFalse();

        // / ANTI-09: Multi-node concurrent race across 32 nodes sharing atomic IDistributedDPoPReplayBackend -> strictly 1 winner!
        var atomicBackend = new InMemoryAtomicReplayBackend();
        var clusterNodes = System.Linq.Enumerable.Range(0, 32)
            .Select(_ => new DistributedCacheDPoPReplayStore(atomicBackend, clock))
            .ToArray();
        var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var raceTasks = System.Linq.Enumerable.Range(0, 32)
            .Select(async idx =>
            {
                await startGate.Task;
                return await clusterNodes[idx].TryAcquireJtiAsync("concurrent-race-jti", TimeSpan.FromMinutes(5));
            })
            .ToArray();
        startGate.SetResult();
        var raceResults = await Task.WhenAll(raceTasks);
        System.Linq.Enumerable.Count(raceResults, r => r).Should().Be(1, "strictly one cluster node may win an atomic JTI reservation");
    }

    private sealed class InMemoryAtomicReplayBackend : IDistributedDPoPReplayBackend
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> _keys = new(StringComparer.Ordinal);

        public Task<bool> TryStoreIfNotExistsAsync(string key, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromResult(_keys.TryAdd(key, 1));
    }

    [Fact]
    public async Task Middleware_EnforcesDPoPBearerQueryStringAndFailClosedMissingTokenScenarios()
    {
        var now = new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(now);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const string rawToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1LTEifQ.sig";

        // Build proof to obtain jkt
        var (validHubProof, jkt) = CreateEcProof(
            ecdsa,
            "ES256",
            "P-256",
            "GET",
            "https://api.example.com/hubs/notifications",
            now.ToUnixTimeSeconds(),
            "jti-hub-1",
            rawToken);

        var options = new DPoPValidationOptions
        {
            AllowQueryStringAccessToken = true,
            QueryStringTokenAllowedPathPrefixes = { "/hubs" },
            CanonicalScheme = "https",
            AllowedHosts = { "api.example.com" }
        };

        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(100, clock), Options.Create(options), clock);
        bool nextCalled = false;
        var middleware = new DPoPProofValidationMiddleware(
            _ =>
            {
                nextCalled = true;
                return Task.CompletedTask;
            },
            validator,
            Options.Create(options));

        static ClaimsPrincipal CreateBoundPrincipal(string cnfJson) =>
            new(new ClaimsIdentity(new[] { new Claim("cnf", cnfJson) }, "Bearer"));

        // 1. SignalR / WebSocket query-string ?access_token= on allowed /hubs path with valid ath -> 200 OK
        var hubCtx = new DefaultHttpContext();
        hubCtx.Request.Method = "GET";
        hubCtx.Request.Scheme = "http"; // behind TLS terminator, CanonicalScheme overrides to https
        hubCtx.Request.Host = new HostString("api.example.com");
        hubCtx.Request.Path = "/hubs/notifications";
        hubCtx.Request.QueryString = new QueryString($"?access_token={rawToken}");
        hubCtx.Request.Headers["DPoP"] = validHubProof;
        hubCtx.User = CreateBoundPrincipal($"{{\"jkt\":\"{jkt}\"}}");
        hubCtx.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(hubCtx);
        nextCalled.Should().BeTrue();
        hubCtx.Response.StatusCode.Should().Be(200);

        // 2. DPoP-bound principal with NO extractable raw token (e.g., query string on non-hub path) -> 401 fail-closed!
        nextCalled = false;
        var (apiProof, _) = CreateEcProof(
            ecdsa,
            "ES256",
            "P-256",
            "GET",
            "https://api.example.com/api/v1/secret",
            now.ToUnixTimeSeconds(),
            "jti-api-no-tok",
            rawToken);

        var missingTokenCtx = new DefaultHttpContext();
        missingTokenCtx.Request.Method = "GET";
        missingTokenCtx.Request.Scheme = "https";
        missingTokenCtx.Request.Host = new HostString("api.example.com");
        missingTokenCtx.Request.Path = "/api/v1/secret";
        missingTokenCtx.Request.QueryString = new QueryString($"?access_token={rawToken}"); // NOT under /hubs!
        missingTokenCtx.Request.Headers["DPoP"] = apiProof;
        missingTokenCtx.User = CreateBoundPrincipal($"{{\"jkt\":\"{jkt}\"}}");
        missingTokenCtx.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(missingTokenCtx);
        nextCalled.Should().BeFalse();
        missingTokenCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 3. Untrusted Host header rejected fail-closed with 401
        var untrustedHostCtx = new DefaultHttpContext();
        untrustedHostCtx.Request.Method = "GET";
        untrustedHostCtx.Request.Scheme = "https";
        untrustedHostCtx.Request.Host = new HostString("attacker.example.com");
        untrustedHostCtx.Request.Path = "/api/v1/secret";
        untrustedHostCtx.Request.Headers.Authorization = $"DPoP {rawToken}";
        untrustedHostCtx.Request.Headers["DPoP"] = apiProof;
        untrustedHostCtx.User = CreateBoundPrincipal($"{{\"jkt\":\"{jkt}\"}}");
        untrustedHostCtx.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(untrustedHostCtx);
        untrustedHostCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 4. Malformed cnf JSON claim fails closed with 401 instead of bypassing DPoP!
        var malformedCnfCtx = new DefaultHttpContext();
        malformedCnfCtx.User = CreateBoundPrincipal("{malformed-json");
        malformedCnfCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(malformedCnfCtx);
        malformedCnfCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 5. SEC-100: Authorization: Bearer <token> downgrade attack on DPoP-bound principal MUST be rejected with 401!
        var (downgradeProof, _) = CreateEcProof(
            ecdsa,
            "ES256",
            "P-256",
            "GET",
            "https://api.example.com/api/v1/secret",
            now.ToUnixTimeSeconds(),
            "jti-bearer-downgrade",
            rawToken);

        var bearerDowngradeCtx = new DefaultHttpContext();
        bearerDowngradeCtx.Request.Method = "GET";
        bearerDowngradeCtx.Request.Scheme = "https";
        bearerDowngradeCtx.Request.Host = new HostString("api.example.com");
        bearerDowngradeCtx.Request.Path = "/api/v1/secret";
        bearerDowngradeCtx.Request.Headers.Authorization = $"Bearer {rawToken}";
        bearerDowngradeCtx.Request.Headers["DPoP"] = downgradeProof;
        bearerDowngradeCtx.User = CreateBoundPrincipal($"{{\"jkt\":\"{jkt}\"}}");
        bearerDowngradeCtx.Response.Body = new MemoryStream();

        nextCalled = false;
        await middleware.InvokeAsync(bearerDowngradeCtx);
        nextCalled.Should().BeFalse();
        bearerDowngradeCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        bearerDowngradeCtx.Response.Body.Position = 0;
        using (var downgradeDoc = await JsonDocument.ParseAsync(bearerDowngradeCtx.Response.Body))
        {
            downgradeDoc.RootElement.GetProperty("code").GetString().Should().Be("DPOP_BEARER_DOWNGRADE_FORBIDDEN");
        }

        // 6. Duplicate DPoP headers (Count > 1) and contradictory duplicate jkt/cnf claims (SEC-104) rejected fail-closed!
        var dupHeaderCtx = new DefaultHttpContext();
        dupHeaderCtx.Request.Method = "GET";
        dupHeaderCtx.Request.Scheme = "https";
        dupHeaderCtx.Request.Host = new HostString("api.example.com");
        dupHeaderCtx.Request.Path = "/api/v1/secret";
        dupHeaderCtx.Request.Headers.Authorization = $"DPoP {rawToken}";
        dupHeaderCtx.Request.Headers["DPoP"] = new Microsoft.Extensions.Primitives.StringValues([downgradeProof, downgradeProof]);
        dupHeaderCtx.User = CreateBoundPrincipal($"{{\"jkt\":\"{jkt}\"}}");
        dupHeaderCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(dupHeaderCtx);
        dupHeaderCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        var conflictingJktCtx = new DefaultHttpContext();
        conflictingJktCtx.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("jkt", jkt),
            new Claim("jkt", "evil-conflicting-jkt")
        ], "DPoP"));
        conflictingJktCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(conflictingJktCtx);
        conflictingJktCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 7. Pre-parse max proof length (<= 8192 chars default) enforced before parsing!
        var oversizedProof = new string('a', 3000) + "." + new string('b', 3000) + "." + new string('c', 2200);
        var oversizedResult = await validator.ValidateAsync(new DPoPProofValidationRequest(
            oversizedProof,
            "GET",
            "https://api.example.com/api/v1/secret",
            jkt,
            rawToken));
        oversizedResult.IsValid.Should().BeFalse();
        oversizedResult.FailureReason.Should().Be(DPoPFailureReason.MalformedProof);

        // 8. DI registration extensions AddDPoPValidation, AddDistributedDPoPReplayStore (cache + atomic backend), UseDPoPValidation
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddDPoPValidation(o => o.MaxProofAge = TimeSpan.FromSeconds(120));
        services.AddDistributedDPoPReplayStore();

        using var sp = services.BuildServiceProvider();
        sp.GetRequiredService<IDPoPReplayStore>().Should().BeOfType<DistributedCacheDPoPReplayStore>();
        sp.GetRequiredService<IDPoPProofValidator>().Should().BeOfType<DPoPProofValidator>();

        var atomicServices = new ServiceCollection();
        atomicServices.AddDPoPValidation();
        atomicServices.AddDistributedDPoPReplayStore<InMemoryAtomicReplayBackend>();
        using var atomicSp = atomicServices.BuildServiceProvider();
        atomicSp.GetRequiredService<IDPoPReplayStore>().Should().BeOfType<DistributedCacheDPoPReplayStore>();

        var appBuilder = new ApplicationBuilder(sp);
        appBuilder.UseDPoPValidation();
        appBuilder.Build().Should().NotBeNull();
    }
}
