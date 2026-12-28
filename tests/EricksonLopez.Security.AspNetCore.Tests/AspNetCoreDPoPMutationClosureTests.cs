// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.AspNetCore.DPoP;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

public sealed class AspNetCoreDPoPMutationClosureTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void DPoPValidationOptions_Defaults_HaveExpectedSecurityValues()
    {
        var opts = new DPoPValidationOptions();
        opts.QueryStringTokenParameterName.Should().Be("access_token");
        opts.ProofHeaderName.Should().Be("DPoP");
    }

    [Fact]
    public void DPoPProofValidationResult_WwwAuthenticateError_MapsFailureReasonsCorrectly()
    {
        var keyMismatch = DPoPProofValidationResult.Failure(DPoPFailureReason.KeyThumbprintMismatch, "C1", "D1");
        keyMismatch.WwwAuthenticateError.Should().Be("invalid_token");

        var missingBinding = DPoPProofValidationResult.Failure(DPoPFailureReason.MissingTokenKeyBinding, "C2", "D2");
        missingBinding.WwwAuthenticateError.Should().Be("invalid_token");

        var other = DPoPProofValidationResult.Failure(DPoPFailureReason.InvalidSignature, "C3", "D3");
        other.WwwAuthenticateError.Should().Be("invalid_dpop_proof");
    }

    [Fact]
    public void TryComputeJwkThumbprint_And_ComputeAccessTokenHash_EnforceRfc7638AndGuards()
    {
        // Known RFC 7638 / deterministic RSA thumbprint check
        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(includePrivateParameters: false);
        var nB64 = Base64UrlEncode(rsaParams.Modulus!);
        var eB64 = Base64UrlEncode(rsaParams.Exponent!);
        var rsaJwk = $"{{\"kty\":\"RSA\",\"n\":\"{nB64}\",\"e\":\"{eB64}\"}}";
        DPoPProofValidator.TryComputeJwkThumbprint(rsaJwk, out var rsaThumbprint).Should().BeTrue();
        var canonicalRsa = $"{{\"e\":\"{eB64}\",\"kty\":\"RSA\",\"n\":\"{nB64}\"}}";
        var expectedRsaJkt = Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRsa)));
        rsaThumbprint.Should().Be(expectedRsaJkt);

        // EC thumbprint exact canonical computation
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ecdsa.ExportParameters(includePrivateParameters: false);
        var xB64 = Base64UrlEncode(ecParams.Q.X!);
        var yB64 = Base64UrlEncode(ecParams.Q.Y!);
        var ecJwk = $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{xB64}\",\"y\":\"{yB64}\"}}";
        DPoPProofValidator.TryComputeJwkThumbprint(ecJwk, out var ecThumbprint).Should().BeTrue();
        var canonicalEc = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{xB64}\",\"y\":\"{yB64}\"}}";
        var expectedEcJkt = Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalEc)));
        ecThumbprint.Should().Be(expectedEcJkt);

        // Depth > 8 rejected
        DPoPProofValidator.TryComputeJwkThumbprint("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":1}}}}}}}}}", out var failThumb).Should().BeFalse();
        failThumb.Should().BeEmpty();

        // ComputeAccessTokenHash guards & exact SHA-256
        var emptyEx = Assert.Throws<ArgumentException>(() => DPoPProofValidator.ComputeAccessTokenHash("  "));
        emptyEx.Message.Should().Contain("cannot be null or whitespace");

        var nonAsciiEx = Assert.Throws<ArgumentException>(() => DPoPProofValidator.ComputeAccessTokenHash("tok-\u00e9"));
        nonAsciiEx.Message.Should().Contain("only ASCII characters");

        DPoPProofValidator.ComputeAccessTokenHash("abc")
            .Should().Be(Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes("abc"))));
    }

    [Fact]
    public async Task ValidateAsync_GuardsLengthsStructureAndHeaderErrors_ReturnExactErrorCodesAndDescriptions()
    {
        var store = new InMemoryDPoPReplayStore(100, new MutableTimeProvider(FixedNow));
        var validator = new DPoPProofValidator(store, timeProvider: new MutableTimeProvider(FixedNow));

        await Assert.ThrowsAsync<ArgumentNullException>(() => validator.ValidateAsync(null!).AsTask());
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            validator.ValidateAsync(MakeReq("a.b.c"), cts.Token).AsTask());

        // Missing token binding
        var missingBinding = await validator.ValidateAsync(new DPoPProofValidationRequest("a.b.c", "GET", "https://api.example.com/x", ExpectedKeyThumbprint: null, RequireKeyBinding: true, RequireAccessTokenHash: false));
        missingBinding.ErrorCode.Should().Be("DPOP_TOKEN_BINDING_MISSING");
        missingBinding.ErrorDescription.Should().Contain("cnf.jkt");

        // Missing proof
        var missingProof = await validator.ValidateAsync(MakeReq(""));
        missingProof.ErrorCode.Should().Be("DPOP_PROOF_MISSING");
        missingProof.ErrorDescription.Should().Contain("Missing DPoP proof header");

        // MaximumProofTokenLength <= 0 fails closed
        var zeroMaxValidator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 0 }));
        var zeroMaxRes = await zeroMaxValidator.ValidateAsync(MakeReq("a.b.c"));
        zeroMaxRes.ErrorCode.Should().Be("DPOP_MALFORMED");
        zeroMaxRes.ErrorDescription.Should().Contain("Malformed or oversized");

        // MaximumProofTokenLength > 8192 allows 8500-char proof past length check
        var largeMaxValidator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 9000 }), new MutableTimeProvider(FixedNow));
        using var rsa = RSA.Create(2048);
        var (okProof, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), new string('j', 256), null);
        var exactBoundaryValidator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = okProof.Length }), new MutableTimeProvider(FixedNow));
        (await exactBoundaryValidator.ValidateAsync(MakeReq(okProof))).IsValid.Should().BeTrue();

        var overByOneValidator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = okProof.Length - 1 }), new MutableTimeProvider(FixedNow));
        var overRes = await overByOneValidator.ValidateAsync(MakeReq(okProof));
        overRes.ErrorCode.Should().Be("DPOP_MALFORMED");
        overRes.ErrorDescription.Should().Contain("Malformed or oversized");

        // > 8192 ProofJwt when MaximumProofTokenLength = 9000 succeeds past length check (fails JWK check, not length check)
        var longHeaderJson = $"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"pad\":\"{new string('p', 6200)}\"}}";
        var longProof = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(longHeaderJson))}.e30.AAAA";
        longProof.Length.Should().BeGreaterThan(8192).And.BeLessThanOrEqualTo(9000);
        var longRes = await largeMaxValidator.ValidateAsync(MakeReq(longProof));
        longRes.ErrorCode.Should().Be("DPOP_JWK_MISSING");

        // Structure checks: firstDot == 0, no dots, empty payload, trailing dot, 4 segments
        (await validator.ValidateAsync(MakeReq(".b.c"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        (await validator.ValidateAsync(MakeReq("abc"))).ErrorDescription.Should().Contain("Malformed DPoP proof token structure");
        (await validator.ValidateAsync(MakeReq("a..c"))).ErrorDescription.Should().Contain("Malformed DPoP proof token structure");
        (await validator.ValidateAsync(MakeReq("a.b."))).ErrorDescription.Should().Contain("Malformed DPoP proof token structure");
        (await validator.ValidateAsync(MakeReq("a.b.c.d"))).ErrorDescription.Should().Contain("3-segment JWS");

        // Base64Url invalid chars: control 0x20, 0x7F, '+', '/', '='
        (await validator.ValidateAsync(MakeReq("a+b.cde.fgh"))).ErrorDescription.Should().Contain("not valid Base64Url");
        (await validator.ValidateAsync(MakeReq("a/b.cde.fgh"))).ErrorDescription.Should().Contain("not valid Base64Url");
        (await validator.ValidateAsync(MakeReq("ab=.cde.fgh"))).ErrorDescription.Should().Contain("not valid Base64Url");
        (await validator.ValidateAsync(MakeReq("ab.cde.f\x7Fg"))).ErrorCode.Should().Be("DPOP_MALFORMED");
    }

    [Fact]
    public async Task ValidateAsync_HeaderJwkCryptoPayloadAndReplayEdges_KillAllBranches()
    {
        var time = new MutableTimeProvider(FixedNow);
        var store = new InMemoryDPoPReplayStore(100, time);
        var validator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions
        {
            MaxProofAge = TimeSpan.FromSeconds(300),
            ClockSkew = TimeSpan.FromSeconds(30),
            ReplayCacheTtl = TimeSpan.FromSeconds(600),
            MaximumJtiLength = 16,
            MaximumRsaKeySizeBits = 2048,
        }), time);

        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(includePrivateParameters: false);
        var nB64 = Base64UrlEncode(rsaParams.Modulus!);

        // 1. Header JSON depth > 8 and invalid JSON and duplicate members
        var deepHeader = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":1}}}}}}}}}"));
        (await validator.ValidateAsync(MakeReq($"{deepHeader}.e30.AAAA")))
            .ErrorDescription.Should().Contain("not valid JSON");

        var dupHeader = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"dpop+jwt\",\"typ\":\"dpop+jwt\"}"));
        (await validator.ValidateAsync(MakeReq($"{dupHeader}.e30.AAAA")))
            .ErrorDescription.Should().Contain("without duplicate members");

        // 2. typ, alg, missing jwk, private jwk, duplicate jwk, missing kty
        var badTyp = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"jwt\",\"alg\":\"RS256\"}"));
        var typRes = await validator.ValidateAsync(MakeReq($"{badTyp}.e30.AAAA"));
        typRes.ErrorCode.Should().Be("DPOP_TYP_INVALID");
        typRes.ErrorDescription.Should().Contain("dpop+jwt");

        var badAlg = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"dpop+jwt\",\"alg\":\"HS256\"}"));
        var algRes = await validator.ValidateAsync(MakeReq($"{badAlg}.e30.AAAA"));
        algRes.ErrorCode.Should().Be("DPOP_ALG_UNSUPPORTED");
        algRes.ErrorDescription.Should().Contain("asymmetric signature algorithm");

        var dupJwk = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{\"kty\":\"RSA\",\"kty\":\"RSA\"}}"));
        var dupJwkRes = await validator.ValidateAsync(MakeReq($"{dupJwk}.e30.AAAA"));
        dupJwkRes.ErrorCode.Should().Be("DPOP_JWK_INVALID");
        dupJwkRes.ErrorDescription.Should().Contain("duplicate JSON properties");

        var noKty = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{\"n\":\"AA\"}}"));
        var noKtyRes = await validator.ValidateAsync(MakeReq($"{noKty}.e30.AAAA"));
        noKtyRes.ErrorCode.Should().Be("DPOP_JWK_INVALID");
        noKtyRes.ErrorDescription.Should().Contain("missing 'kty'");

        // 3. RSA exponent even (4 -> "BA") and exponent == 1 ("AQ") vs exponent == 3 ("Aw")
        var evenExpHdr = Base64UrlEncode(Encoding.UTF8.GetBytes($"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{nB64}\",\"e\":\"BA\"}}}}"));
        (await validator.ValidateAsync(MakeReq($"{evenExpHdr}.e30.AAAA")))
            .ErrorDescription.Should().Contain("RSA 'jwk' public parameters are invalid");

        var oneExpHdr = Base64UrlEncode(Encoding.UTF8.GetBytes($"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{nB64}\",\"e\":\"AQ\"}}}}"));
        (await validator.ValidateAsync(MakeReq($"{oneExpHdr}.e30.AAAA")))
            .ErrorDescription.Should().Contain("RSA 'jwk' public parameters are invalid");

        // Exponent == 3 ("Aw") passes exponent check and reaches modulus bit size or signature check
        var threeExpHdr = Base64UrlEncode(Encoding.UTF8.GetBytes($"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{nB64}\",\"e\":\"Aw\"}}}}"));
        var threeExpRes = await validator.ValidateAsync(MakeReq($"{threeExpHdr}.e30.AAAA"));
        threeExpRes.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");

        // RSA 3072 > MaximumRsaKeySizeBits (2048) fails with exact size error
        using var rsa3072 = RSA.Create(3072);
        var (p3072, _) = CreateRsaProof(rsa3072, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j1", null);
        var sizeRes = await validator.ValidateAsync(MakeReq(p3072));
        sizeRes.ErrorCode.Should().Be("DPOP_RSA_KEY_SIZE_INVALID");
        sizeRes.ErrorDescription.Should().Contain("3072 bits").And.Contain("2048 and 2048");

        // RSA modulus exactly 2048 == MaximumRsaKeySizeBits succeeds!
        var (p2048, jkt2048) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-2048-exact", null);
        (await validator.ValidateAsync(MakeReq(p2048))).IsValid.Should().BeTrue();

        // KeyThumbprintMismatch exact error
        var (pMismatch, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-mis", null);
        var misRes = await validator.ValidateAsync(new DPoPProofValidationRequest(pMismatch, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: "wrong-thumbprint", RequireKeyBinding: true, RequireAccessTokenHash: false));
        misRes.ErrorCode.Should().Be("DPOP_KEY_MISMATCH");
        misRes.ErrorDescription.Should().Contain("does not match the bound access token");

        // Invalid signature exact error
        var sigParts = pMismatch.Split('.');
        var badSigProof = $"{sigParts[0]}.{sigParts[1]}.{Base64UrlEncode(new byte[rsaParams.Modulus!.Length])}";
        var badSigRes = await validator.ValidateAsync(new DPoPProofValidationRequest(badSigProof, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: jkt2048, RequireKeyBinding: true, RequireAccessTokenHash: false));
        badSigRes.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");
        badSigRes.ErrorDescription.Should().Contain("signature verification failed");

        // Valid on-curve EC key with invalid signature -> DPOP_SIGNATURE_INVALID
        using var ecBadSig = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecBadParams = ecBadSig.ExportParameters(includePrivateParameters: false);
        var ecBadPointHdr = Base64UrlEncode(Encoding.UTF8.GetBytes($"{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{Base64UrlEncode(ecBadParams.Q.X!)}\",\"y\":\"{Base64UrlEncode(ecBadParams.Q.Y!)}\"}}}}"));
        var ecBadPointSig = Base64UrlEncode(new byte[64]);
        var ecBadRes = await validator.ValidateAsync(MakeReq($"{ecBadPointHdr}.e30.{ecBadPointSig}"));
        ecBadRes.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");

        // Payload errors: invalid JSON, depth > 8, duplicate members, htm, htu, iat, ath non-string, jti length
        var notJsonPayload = CreateRawSignedRsaProof(rsa, "not-json");
        (await validator.ValidateAsync(MakeReq(notJsonPayload)))
            .ErrorDescription.Should().Contain("payload is not valid JSON");

        var deepPayload = CreateRawSignedRsaProof(rsa, "{\"htm\":\"GET\",\"htu\":\"https://api.example.com/x\",\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":1}}}}}}}}}");
        (await validator.ValidateAsync(MakeReq(deepPayload)))
            .ErrorDescription.Should().Contain("payload is not valid JSON");

        var dupPayload = CreateRawSignedRsaProof(rsa, $"{{\"htm\":\"GET\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/x\",\"iat\":{FixedNow.ToUnixTimeSeconds()},\"jti\":\"j2\"}}");
        (await validator.ValidateAsync(MakeReq(dupPayload)))
            .ErrorDescription.Should().Contain("without duplicate members");

        // htm mismatch & empty request.HttpMethod
        var (pHtm, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-htm", null);
        var htmRes = await validator.ValidateAsync(MakeReq(pHtm, method: ""));
        htmRes.ErrorCode.Should().Be("DPOP_METHOD_MISMATCH");
        htmRes.ErrorDescription.Should().Contain("'htm' claim does not match");

        // htu URI checks: empty expected, ? at start, userinfo on expected, %20 allowed vs %1F/%09/%0A/%0F/%0g/%0G rejected, dot segments
        var (pSpace, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/a%20b", FixedNow.ToUnixTimeSeconds(), "j-sp", null);
        (await validator.ValidateAsync(MakeReq(pSpace, uri: "https://api.example.com/a%20b"))).IsValid.Should().BeTrue();

        var (pPct09, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/a%39b", FixedNow.ToUnixTimeSeconds(), "j-39", null);
        (await validator.ValidateAsync(MakeReq(pPct09, uri: "https://api.example.com/a%39b"))).IsValid.Should().BeTrue();

        var (pPctAf, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/a%3fb", FixedNow.ToUnixTimeSeconds(), "j-3f", null);
        (await validator.ValidateAsync(MakeReq(pPctAf, uri: "https://api.example.com/a%3fb"))).IsValid.Should().BeTrue();

        var (pPctUpperF, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/a%3Fb", FixedNow.ToUnixTimeSeconds(), "j-3F", null);
        (await validator.ValidateAsync(MakeReq(pPctUpperF, uri: "https://api.example.com/a%3Fb"))).IsValid.Should().BeTrue();

        foreach (var badUri in new[]
        {
            "?q=1",
            "ftp://api.example.com/x",
            "https://api.example.com/a%1Fb",
            "https://api.example.com/a%7Fb",
            "https://api.example.com/a%0gb",
            "https://api.example.com/./x",
            "https://api.example.com/x/..",
        })
        {
            var (pBadUri, _) = CreateRsaProof(rsa, "RS256", "GET", badUri, FixedNow.ToUnixTimeSeconds(), "j-u", null);
            var uriRes = await validator.ValidateAsync(MakeReq(pBadUri, uri: badUri));
            uriRes.ErrorCode.Should().Be("DPOP_URI_MISMATCH");
            uriRes.ErrorDescription.Should().Contain("'htu' claim does not match");
        }

        // iat <= 0 (0 and -5), future with negative ClockSkew, past boundary == MaxProofAge + ClockSkew (succeeds) vs -1 (fails)
        var (pIatZero, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", 0, "j-i0", null);
        (await validator.ValidateAsync(MakeReq(pIatZero)))
            .ErrorDescription.Should().Contain("'iat' claim is missing or invalid");

        var negSkewValidator = new DPoPProofValidator(store, Options.Create(new DPoPValidationOptions
        {
            ClockSkew = TimeSpan.FromSeconds(-10),
            MaxProofAge = TimeSpan.FromSeconds(100),
        }), time);
        var (pNegSkewPast, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds() - 90, "j-ns1", null);
        (await negSkewValidator.ValidateAsync(MakeReq(pNegSkewPast))).IsValid.Should().BeTrue();
        var (pNegSkewExpired, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds() - 91, "j-ns2", null);
        (await negSkewValidator.ValidateAsync(MakeReq(pNegSkewExpired)))
            .ErrorCode.Should().Be("DPOP_PROOF_EXPIRED");
        var (pNegSkewFuture, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds() + 1, "j-ns3", null);
        (await negSkewValidator.ValidateAsync(MakeReq(pNegSkewFuture)))
            .ErrorCode.Should().Be("DPOP_PROOF_EXPIRED");

        // Exact past boundary (330s) succeeds, 331s fails
        var (pPastOk, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds() - 330, "j-pastok", null);
        (await validator.ValidateAsync(MakeReq(pPastOk))).IsValid.Should().BeTrue();
        var (pPastBad, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds() - 331, "j-pastbad", null);
        (await validator.ValidateAsync(MakeReq(pPastBad)))
            .ErrorDescription.Should().Contain("outside the permitted clock skew");

        // ath non-string
        var numAthPayload = CreateRawSignedRsaProof(rsa, $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com/x\",\"iat\":{FixedNow.ToUnixTimeSeconds()},\"jti\":\"j-athnum\",\"ath\":123}}");
        var athNumRes = await validator.ValidateAsync(MakeReq(numAthPayload));
        athNumRes.ErrorCode.Should().Be("DPOP_ATH_INVALID");
        athNumRes.ErrorDescription.Should().Contain("'ath' claim must be a string");

        // jti length == MaximumJtiLength (16) succeeds, 17 fails
        var (pJti16, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), new string('a', 16), null);
        (await validator.ValidateAsync(MakeReq(pJti16))).IsValid.Should().BeTrue();
        var (pJti17, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), new string('a', 17), null);
        var jti17Res = await validator.ValidateAsync(MakeReq(pJti17));
        jti17Res.ErrorCode.Should().Be("DPOP_JTI_MISSING");
        jti17Res.ErrorDescription.Should().Contain("exceeds maximum length");

        // RequireAccessTokenHash failure branches
        var (pNoAth, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-noath", null);
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pNoAth, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: null, RequireKeyBinding: false, RequireAccessTokenHash: true)))
            .ErrorCode.Should().Be("DPOP_ACCESS_TOKEN_MISSING");
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pNoAth, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: null, RawAccessToken: "tok", RequireKeyBinding: false, RequireAccessTokenHash: true)))
            .ErrorCode.Should().Be("DPOP_ATH_MISSING");

        var (pBadTok, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-nonascii", "tok");
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pBadTok, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: null, RawAccessToken: "tok-\u00e9", RequireKeyBinding: false, RequireAccessTokenHash: true)))
            .ErrorDescription.Should().Contain("non-ASCII");
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pBadTok, "GET", "https://api.example.com/x", ExpectedKeyThumbprint: null, RawAccessToken: "other-tok", RequireKeyBinding: false, RequireAccessTokenHash: true)))
            .ErrorDescription.Should().Contain("does not match the presented access token");

        // ReplayCacheTtl fallback when <= 0 + replay rejected
        var mockStore = Substitute.For<IDPoPReplayStore>();
        TimeSpan capturedTtl = default;
        mockStore.TryAcquireJtiAsync(Arg.Any<string>(), Arg.Do<TimeSpan>(t => capturedTtl = t), Arg.Any<CancellationToken>())
            .Returns(_ => ValueTask.FromResult(true), _ => ValueTask.FromResult(false));
        var fallbackTtlValidator = new DPoPProofValidator(mockStore, Options.Create(new DPoPValidationOptions
        {
            MaxProofAge = TimeSpan.FromSeconds(120),
            ClockSkew = TimeSpan.FromSeconds(15),
            ReplayCacheTtl = TimeSpan.Zero,
        }), time);
        var (pTtl, _) = CreateRsaProof(rsa, "RS256", "GET", "https://api.example.com/x", FixedNow.ToUnixTimeSeconds(), "j-ttl1", null);
        (await fallbackTtlValidator.ValidateAsync(MakeReq(pTtl))).IsValid.Should().BeTrue();
        capturedTtl.Should().Be(TimeSpan.FromSeconds(135));

        var replayed = await fallbackTtlValidator.ValidateAsync(MakeReq(pTtl));
        replayed.ErrorCode.Should().Be("DPOP_REPLAYED");
        replayed.ErrorDescription.Should().Contain("already been presented");
    }

    [Theory]
    [InlineData("ES256", "P-256", 32)]
    [InlineData("ES384", "P-384", 48)]
    [InlineData("ES512", "P-521", 66)]
    public async Task ValidateAsync_OffCurveEcdsaPublicKey_ReturnsInvalidSignatureFailClosed(
        string alg,
        string curveName,
        int coordinateBytes)
    {
        var time = new MutableTimeProvider(FixedNow);
        var store = new InMemoryDPoPReplayStore(100, time);
        var validator = new DPoPProofValidator(store, timeProvider: time);

        // 1. All-zero (0, 0) coordinates (point at infinity / off-curve)
        var zeroCoord = Base64UrlEncode(new byte[coordinateBytes]);
        var zeroHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(
            $"{{\"typ\":\"dpop+jwt\",\"alg\":\"{alg}\",\"jwk\":{{\"kty\":\"EC\",\"crv\":\"{curveName}\",\"x\":\"{zeroCoord}\",\"y\":\"{zeroCoord}\"}}}}"));
        var sig = Base64UrlEncode(new byte[coordinateBytes * 2]);

        var zeroResult = await validator.ValidateAsync(MakeReq($"{zeroHeader}.e30.{sig}"));
        zeroResult.IsValid.Should().BeFalse();
        zeroResult.FailureReason.Should().Be(DPoPFailureReason.InvalidSignature);
        zeroResult.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");
        zeroResult.WwwAuthenticateError.Should().Be("invalid_dpop_proof");

        // 2. Valid curve point with flipped y LSB (guaranteed off-curve)
        var curve = curveName switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521
        };
        using var ecdsa = ECDsa.Create(curve);
        var validParams = ecdsa.ExportParameters(includePrivateParameters: false);
        var offCurveY = (byte[])validParams.Q.Y!.Clone();
        offCurveY[^1] ^= 0x01;

        var offCurveHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(
            $"{{\"typ\":\"dpop+jwt\",\"alg\":\"{alg}\",\"jwk\":{{\"kty\":\"EC\",\"crv\":\"{curveName}\",\"x\":\"{Base64UrlEncode(validParams.Q.X!)}\",\"y\":\"{Base64UrlEncode(offCurveY)}\"}}}}"));

        var offCurveResult = await validator.ValidateAsync(MakeReq($"{offCurveHeader}.e30.{sig}"));
        offCurveResult.IsValid.Should().BeFalse();
        offCurveResult.FailureReason.Should().Be(DPoPFailureReason.InvalidSignature);
        offCurveResult.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");
        offCurveResult.WwwAuthenticateError.Should().Be("invalid_dpop_proof");
    }

    [Fact]
    public async Task ValidateAsync_InvalidRsaParametersInJwk_ReturnsInvalidSignatureFailClosed()
    {
        var time = new MutableTimeProvider(FixedNow);
        var store = new InMemoryDPoPReplayStore(100, time);
        var validator = new DPoPProofValidator(store, timeProvider: time);

        // 2048-bit modulus with oversized 257-byte odd exponent (> modulus) causes CryptographicException in RSA.ImportParameters
        var modulus = new byte[256];
        modulus[0] = 0x80;
        modulus[^1] = 0x01;
        var oversizedExponent = new byte[257];
        oversizedExponent[0] = 0x01;
        oversizedExponent[^1] = 0x01;

        var header = Base64UrlEncode(Encoding.UTF8.GetBytes(
            $"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{Base64UrlEncode(modulus)}\",\"e\":\"{Base64UrlEncode(oversizedExponent)}\"}}}}"));
        var sig = Base64UrlEncode(new byte[256]);

        var result = await validator.ValidateAsync(MakeReq($"{header}.e30.{sig}"));
        result.IsValid.Should().BeFalse();
        result.FailureReason.Should().Be(DPoPFailureReason.InvalidSignature);
        result.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");
        result.WwwAuthenticateError.Should().Be("invalid_dpop_proof");
    }

    [Fact]
    public async Task DPoPReplayStores_BoundariesAndFailureRecovery_EnforceContracts()
    {
        var time = new MutableTimeProvider(FixedNow);

        // 1. InMemoryDPoPReplayStore
        var outOfRange = Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryDPoPReplayStore(0));
        outOfRange.Message.Should().Contain("greater than zero");

        var memStore = new InMemoryDPoPReplayStore(10, time);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => memStore.TryAcquireJtiAsync("j1", TimeSpan.FromSeconds(10), cts.Token).AsTask());

        (await memStore.TryAcquireJtiAsync(new string('a', 512), TimeSpan.FromSeconds(10))).Should().BeTrue();
        (await memStore.TryAcquireJtiAsync(new string('a', 513), TimeSpan.FromSeconds(10))).Should().BeFalse();

        // Exact boundary existingExpiry == now: expired and replaceable; then capacity prune at exact kvp.Value == now
        var memStoreCap1 = new InMemoryDPoPReplayStore(1, time);
        (await memStoreCap1.TryAcquireJtiAsync("j-cap1", TimeSpan.FromSeconds(10))).Should().BeTrue();
        time.SetUtcNow(FixedNow.AddSeconds(10));
        (await memStoreCap1.TryAcquireJtiAsync("j-new", TimeSpan.FromSeconds(10))).Should().BeTrue();

        // Also test same-key replacement at exact boundary existingExpiry == now
        var memStore2 = new InMemoryDPoPReplayStore(2, time);
        (await memStore2.TryAcquireJtiAsync("same", TimeSpan.FromSeconds(5))).Should().BeTrue();
        time.Advance(TimeSpan.FromSeconds(5));
        (await memStore2.TryAcquireJtiAsync("same", TimeSpan.FromSeconds(5))).Should().BeTrue();

        // 2. DistributedCacheDPoPReplayStore (default vs trimmed prefix on both constructors, empty byte[], TTL options, release on failure)
        var distCache = Substitute.For<IDistributedCache>();
        var capturedKeys = new List<string>();
        var capturedOptions = new List<DistributedCacheEntryOptions>();
        distCache.GetAsync(Arg.Do<string>(k => capturedKeys.Add(k)), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<byte[]?>(Array.Empty<byte>()), Task.FromException<byte[]?>(new InvalidOperationException("cache down")), Task.FromResult<byte[]?>(null));
        distCache.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Do<DistributedCacheEntryOptions>(o => capturedOptions.Add(o)), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);

        var distStoreDefault = new DistributedCacheDPoPReplayStore(distCache, time, keyPrefix: "   ");
        await Assert.ThrowsAsync<OperationCanceledException>(() => distStoreDefault.TryAcquireJtiAsync("j1", TimeSpan.FromSeconds(10), cts.Token).AsTask());
        (await distStoreDefault.TryAcquireJtiAsync("j1", TimeSpan.Zero)).Should().BeFalse();
        (await distStoreDefault.TryAcquireJtiAsync(new string('b', 513), TimeSpan.FromSeconds(10))).Should().BeFalse();

        // Empty byte[] in GetAsync allows acquisition and uses default prefix + TTL option
        (await distStoreDefault.TryAcquireJtiAsync(new string('b', 512), TimeSpan.FromSeconds(42))).Should().BeTrue();
        capturedKeys[^1].Should().StartWith("sec:dpop:jti:");
        capturedOptions[^1].AbsoluteExpirationRelativeToNow.Should().Be(TimeSpan.FromSeconds(42));

        // Exception in GetAsync returns false AND releases local barrier so retry succeeds
        (await distStoreDefault.TryAcquireJtiAsync("recover-me", TimeSpan.FromSeconds(10))).Should().BeFalse();
        (await distStoreDefault.TryAcquireJtiAsync("recover-me", TimeSpan.FromSeconds(10))).Should().BeTrue();

        // Atomic backend constructor with custom trimmed prefix & default prefix
        var atomicBackend = Substitute.For<IDistributedDPoPReplayBackend>();
        atomicBackend.TryStoreIfNotExistsAsync(Arg.Do<string>(k => capturedKeys.Add(k)), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(true));
        var atomicTrimmed = new DistributedCacheDPoPReplayStore(atomicBackend, time, keyPrefix: "  my:prefix:  ");
        (await atomicTrimmed.TryAcquireJtiAsync("j2", TimeSpan.FromSeconds(10))).Should().BeTrue();
        capturedKeys[^1].Should().Be("my:prefix:j2");

        var atomicDefault = new DistributedCacheDPoPReplayStore(atomicBackend, time, keyPrefix: "");
        (await atomicDefault.TryAcquireJtiAsync("j3", TimeSpan.FromSeconds(10))).Should().BeTrue();
        capturedKeys[^1].Should().Be("sec:dpop:jti:j3");
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_AllHeaderSchemeHostQueryAndSanitizationPaths_BehaveStrictly()
    {
        var validator = Substitute.For<IDPoPProofValidator>();
        DPoPProofValidationRequest? capturedReq = null;
        validator.ValidateAsync(Arg.Do<DPoPProofValidationRequest>(r => capturedReq = r), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(DPoPProofValidationResult.Success("j1", "jkt1", FixedNow)));

        bool nextCalled = false;
        var mw = new DPoPProofValidationMiddleware(
            _ => { nextCalled = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions
            {
                ProofHeaderName = "  X-Custom-DPoP ",
                AllowQueryStringAccessToken = true,
                QueryStringTokenParameterName = "  tok ",
                QueryStringTokenAllowedPathPrefixes = { "/hubs" },
                AllowedHosts = { "api.example.com" },
            }));

        await Assert.ThrowsAsync<ArgumentNullException>(() => mw.InvokeAsync(null!));

        // 1. Unauthenticated passes through
        var unauthCtx = CreateHttpContext();
        await mw.InvokeAsync(unauthCtx);
        nextCalled.Should().BeTrue();

        // 2. Plain Bearer authenticated when RequireDPoPForAllAuthenticatedRequests=false passes through
        nextCalled = false;
        var plainCtx = CreateHttpContext(authenticated: true);
        plainCtx.Request.Headers["Authorization"] = "Bearer plain-tok";
        await mw.InvokeAsync(plainCtx);
        nextCalled.Should().BeTrue();

        // 3. Conflicting jkt / malformed cnf -> 401 DPOP_CNF_MALFORMED
        var conflictCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1"), new Claim("cnf", "{\"jkt\":\"jkt2\"}")]);
        await mw.InvokeAsync(conflictCtx);
        conflictCtx.Response.StatusCode.Should().Be(401);
        ReadJsonProperty(conflictCtx.Response.Body, "code").Should().Be("DPOP_CNF_MALFORMED");

        var deepCnfCtx = CreateHttpContext(authenticated: true, claims: [new Claim("cnf", "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}")]);
        await mw.InvokeAsync(deepCnfCtx);
        deepCnfCtx.Response.StatusCode.Should().Be(401);
        ReadJsonProperty(deepCnfCtx.Response.Body, "code").Should().Be("DPOP_CNF_MALFORMED");

        var whitespaceJktCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "  ")]);
        await mw.InvokeAsync(whitespaceJktCtx);
        whitespaceJktCtx.Response.StatusCode.Should().Be(401);
        ReadJsonProperty(whitespaceJktCtx.Response.Body, "code").Should().Be("DPOP_CNF_MALFORMED");

        // 4. Multiple Authorization headers -> Bearer downgrade forbidden
        var multiAuthCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        multiAuthCtx.Request.Headers["Authorization"] = new StringValues(["DPoP t1", "DPoP t2"]);
        await mw.InvokeAsync(multiAuthCtx);
        multiAuthCtx.Response.StatusCode.Should().Be(401);
        ReadJsonProperty(multiAuthCtx.Response.Body, "code").Should().Be("DPOP_BEARER_DOWNGRADE_FORBIDDEN");

        // 5. Missing/empty/duplicate DPoP proof header
        var emptyProofCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        emptyProofCtx.Request.Headers["Authorization"] = "DPoP t1";
        emptyProofCtx.Request.Headers["X-Custom-DPoP"] = "   ";
        await mw.InvokeAsync(emptyProofCtx);
        emptyProofCtx.Response.StatusCode.Should().Be(401);
        ReadJsonProperty(emptyProofCtx.Response.Body, "code").Should().Be("DPOP_PROOF_MISSING");

        // 6. Query-string token extraction on allowed path, disallowed path, and missing/duplicate query param
        var qsOkCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        qsOkCtx.Request.Scheme = "https";
        qsOkCtx.Request.Host = new HostString("api.example.com", 443);
        qsOkCtx.Request.Path = "/hubs/chat";
        qsOkCtx.Request.QueryString = new QueryString("?tok=%20my-ws-tok%20");
        qsOkCtx.Request.Headers["X-Custom-DPoP"] = "proof-1";
        await mw.InvokeAsync(qsOkCtx);
        qsOkCtx.Response.StatusCode.Should().Be(200);
        capturedReq!.RawAccessToken.Should().Be("my-ws-tok");
        capturedReq.HttpUri.Should().Be("https://api.example.com/hubs/chat"); // default port 443 stripped!
        capturedReq.RequireKeyBinding.Should().BeTrue();
        capturedReq.RequireAccessTokenHash.Should().BeTrue();

        // Disallowed query path
        var qsBadPathCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        qsBadPathCtx.Request.Scheme = "http";
        qsBadPathCtx.Request.Host = new HostString("api.example.com", 80);
        qsBadPathCtx.Request.Path = "/api/orders";
        qsBadPathCtx.Request.QueryString = new QueryString("?tok=abc");
        qsBadPathCtx.Request.Headers["X-Custom-DPoP"] = "proof-1";
        await mw.InvokeAsync(qsBadPathCtx);
        ReadJsonProperty(qsBadPathCtx.Response.Body, "code").Should().Be("DPOP_ACCESS_TOKEN_MISSING");

        // Allowed path but whitespace query token -> DPOP_ACCESS_TOKEN_MISSING
        var qsEmptyTokCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        qsEmptyTokCtx.Request.Scheme = "https";
        qsEmptyTokCtx.Request.Host = new HostString("api.example.com");
        qsEmptyTokCtx.Request.Path = "/hubs/chat";
        qsEmptyTokCtx.Request.QueryString = new QueryString("?tok=%20%20");
        qsEmptyTokCtx.Request.Headers["X-Custom-DPoP"] = "proof-1";
        await mw.InvokeAsync(qsEmptyTokCtx);
        ReadJsonProperty(qsEmptyTokCtx.Response.Body, "code").Should().Be("DPOP_ACCESS_TOKEN_MISSING");

        // 7. Untrusted host / non-default port with AllowedHosts
        var badHostCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        badHostCtx.Request.Scheme = "https";
        badHostCtx.Request.Host = new HostString("api.example.com", 8443); // not default port, not in AllowedHosts
        badHostCtx.Request.Headers["Authorization"] = "DPoP tok";
        badHostCtx.Request.Headers["X-Custom-DPoP"] = "proof-1";
        await mw.InvokeAsync(badHostCtx);
        ReadJsonProperty(badHostCtx.Response.Body, "code").Should().Be("DPOP_HOST_UNTRUSTED");

        // 8. Validator failure with control chars in description -> WWW-Authenticate sanitized & JSON body written
        validator.ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(DPoPProofValidationResult.Failure(
                DPoPFailureReason.InvalidSignature,
                "DPOP_BAD",
                "Bad \"quote\"\r\n\0desc")));
        var failCtx = CreateHttpContext(authenticated: true, claims: [new Claim("jkt", "jkt1")]);
        failCtx.Request.Scheme = "https";
        failCtx.Request.Host = new HostString("api.example.com");
        failCtx.Request.Headers["Authorization"] = "DPoP tok";
        failCtx.Request.Headers["X-Custom-DPoP"] = "proof-1";
        await mw.InvokeAsync(failCtx);
        failCtx.Response.StatusCode.Should().Be(401);
        failCtx.Response.ContentType.Should().Be("application/json");
        var wwwAuth = failCtx.Response.Headers["WWW-Authenticate"].ToString();
        wwwAuth.Should().Contain("DPoP error=\"invalid_dpop_proof\", error_description=\"Bad 'quote'desc\"");
        ReadJsonProperty(failCtx.Response.Body, "error").Should().Be("Bad \"quote\"\r\n\0desc");
    }

    private static DPoPProofValidationRequest MakeReq(
        string proofJwt,
        string method = "GET",
        string uri = "https://api.example.com/x") =>
        new(proofJwt, method, uri, ExpectedKeyThumbprint: null, RawAccessToken: null, RequireKeyBinding: false, RequireAccessTokenHash: false);

    private static DefaultHttpContext CreateHttpContext(bool authenticated = false, params Claim[] claims)
    {
        var ctx = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        if (authenticated)
        {
            ctx.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test"));
        }

        return ctx;
    }

    private static string ReadJsonProperty(Stream body, string propName)
    {
        body.Position = 0;
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty(propName).GetString()!;
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static (string ProofJwt, string JwkThumbprint) CreateRsaProof(
        RSA rsa,
        string alg,
        string htm,
        string htu,
        long iat,
        string jti,
        string? rawAccessToken)
    {
        var pubParams = rsa.ExportParameters(includePrivateParameters: false);
        var nB64 = Base64UrlEncode(pubParams.Modulus!);
        var eB64 = Base64UrlEncode(pubParams.Exponent!);
        var pubJwk = $"{{\"e\":\"{eB64}\",\"kty\":\"RSA\",\"n\":\"{nB64}\"}}";
        DPoPProofValidator.TryComputeJwkThumbprint(pubJwk, out var jkt);

        var headerJson = $"{{\"typ\":\"dpop+jwt\",\"alg\":\"{alg}\",\"jwk\":{pubJwk}}}";
        var athPart = string.IsNullOrEmpty(rawAccessToken) ? "" : $",\"ath\":\"{DPoPProofValidator.ComputeAccessTokenHash(rawAccessToken)}\"";
        var payloadJson = $"{{\"htm\":\"{htm}\",\"htu\":\"{htu}\",\"iat\":{iat},\"jti\":\"{jti}\"{athPart}}}";
        var signingInput = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson))}.{Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson))}";
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return ($"{signingInput}.{Base64UrlEncode(sig)}", jkt);
    }

    private static string CreateRawSignedRsaProof(RSA rsa, string payloadJson)
    {
        var pubParams = rsa.ExportParameters(includePrivateParameters: false);
        var nB64 = Base64UrlEncode(pubParams.Modulus!);
        var eB64 = Base64UrlEncode(pubParams.Exponent!);
        var headerJson = $"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{{\"e\":\"{eB64}\",\"kty\":\"RSA\",\"n\":\"{nB64}\"}}}}";
        var signingInput = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson))}.{Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson))}";
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64UrlEncode(sig)}";
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public MutableTimeProvider(DateTimeOffset utcNow) => _utcNow = utcNow;

        public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }
}
