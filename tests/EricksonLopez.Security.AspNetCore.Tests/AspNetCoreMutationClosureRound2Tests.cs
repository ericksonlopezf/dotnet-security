// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.AspNetCore.Hosting;
using EricksonLopez.Security.AspNetCore.Identity;
using EricksonLopez.Security.AspNetCore.Revocation;
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Xunit;

public sealed class AspNetCoreMutationClosureRound2Tests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    private static DPoPProofValidationRequest Req(
        string proofJwt,
        string method = "GET",
        string uri = "https://api.example.com/orders",
        string? jkt = null,
        string? rawAccessToken = null,
        bool requireBinding = false,
        bool requireAth = false) =>
        new(proofJwt, method, uri, jkt, rawAccessToken, requireBinding, requireAth);

    [Fact]
    public async Task DPoPProofValidator_BoundaryLengthsNestingErrorsAndTtl_KillRemainingMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        var spyStore = new SpyReplayStore();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();

        // 1. MaximumProofTokenLength == 4096 accepts okProof, == 0 rejects okProof, ReplayCacheTtl default = MaxProofAge + ClockSkew
        var validatorDefault = new DPoPProofValidator(
            spyStore,
            Options.Create(new DPoPValidationOptions()),
            timeProvider);
        var okProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds());
        var okRes = await validatorDefault.ValidateAsync(Req(okProof));
        okRes.IsValid.Should().BeTrue();
        spyStore.LastTtl.Should().Be(new DPoPValidationOptions().MaxProofAge + new DPoPValidationOptions().ClockSkew);

        var validatorZeroMax = new DPoPProofValidator(
            spyStore,
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 0 }),
            timeProvider);
        var zeroMaxOkRes = await validatorZeroMax.ValidateAsync(Req(okProof));
        zeroMaxOkRes.ErrorCode.Should().Be("DPOP_MALFORMED");

        var over8192 = new string('a', 8193);
        var res8193 = await validatorDefault.ValidateAsync(Req(over8192));
        res8193.ErrorCode.Should().Be("DPOP_MALFORMED");

        // 2. MaximumProofTokenLength == 8192 vs > 8192
        var validatorExact8192 = new DPoPProofValidator(
            new SpyReplayStore(),
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 8192 }),
            timeProvider);
        var resUnder8192 = await validatorExact8192.ValidateAsync(Req(okProof));
        resUnder8192.IsValid.Should().BeTrue();

        var validator10k = new DPoPProofValidator(
            new SpyReplayStore(),
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 10_000 }),
            timeProvider);
        var hugePad = new string('a', 8_200);
        var res10k = await validator10k.ValidateAsync(Req($"a.{hugePad}.c"));
        res10k.ErrorDescription.Should().NotContain("maximum allowed size");

        // 3. Explicit positive ReplayCacheTtl & negative ClockSkew clamped via Math.Max(0L, ...)
        var spyExplicitTtl = new SpyReplayStore();
        var explicitTtlValidator = new DPoPProofValidator(
            spyExplicitTtl,
            Options.Create(new DPoPValidationOptions
            {
                ReplayCacheTtl = TimeSpan.FromMinutes(12),
                ClockSkew = TimeSpan.FromSeconds(-30),
            }),
            timeProvider);
        var resSkew = await explicitTtlValidator.ValidateAsync(
            Req(CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds())));
        resSkew.IsValid.Should().BeTrue();
        spyExplicitTtl.LastTtl.Should().Be(TimeSpan.FromMinutes(12));

        // 4. MaxDepth = 8 JSON rejection
        var deepNestedHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(
            """{"typ":"dpop+jwt","alg":"ES256","extra":[[[[[[[[[1]]]]]]]]]}"""));
        var deepRes = await validatorDefault.ValidateAsync(Req($"{deepNestedHeader}.e30.c2ln"));
        deepRes.ErrorCode.Should().Be("DPOP_MALFORMED");

        // 5. Dot boundary: leading dot (.b.c -> firstDot == 0) & 4 segments (a.b.c.d)
        (await validatorDefault.ValidateAsync(Req(".e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        (await validatorDefault.ValidateAsync(Req($"{okProof}.extra"))).ErrorCode.Should().Be("DPOP_MALFORMED");

        // 6. Base64Url characters <= 0x20 (space) and >= 0x7F (DEL \x7f) and length % 4 == 1
        (await validatorDefault.ValidateAsync(Req("ab cd.e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        (await validatorDefault.ValidateAsync(Req("ab\x7fcd.e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        (await validatorDefault.ValidateAsync(Req("a.e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");

        // 7. Missing jwk, private jwk key, invalid EC params & exact ErrorCode / ErrorDescription
        var noJwkHdr = Base64UrlEncode(Encoding.UTF8.GetBytes("""{"typ":"dpop+jwt","alg":"ES256"}"""));
        var noJwkRes = await validatorDefault.ValidateAsync(Req($"{noJwkHdr}.e30.c2ln"));
        noJwkRes.ErrorCode.Should().Be("DPOP_JWK_MISSING");
        noJwkRes.ErrorDescription.Should().Contain("'jwk'");

        var privJwkHdr = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "EC",
                ["crv"] = "P-256",
                ["x"] = jwk["x"],
                ["y"] = jwk["y"],
                ["d"] = Base64UrlEncode(new byte[32]),
            },
        })));
        var privRes = await validatorDefault.ValidateAsync(Req($"{privJwkHdr}.e30.c2ln"));
        privRes.ErrorCode.Should().Be("DPOP_JWK_PRIVATE_KEY_FORBIDDEN");
        privRes.ErrorDescription.Should().Contain("private or symmetric key parameters");

        var wrongLenEcHdr = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "EC",
                ["crv"] = "P-256",
                ["x"] = Base64UrlEncode(new byte[16]),
                ["y"] = Base64UrlEncode(new byte[32]),
            },
        })));
        var wrongLenRes = await validatorDefault.ValidateAsync(Req($"{wrongLenEcHdr}.e30.c2ln"));
        wrongLenRes.ErrorCode.Should().Be("DPOP_JWK_INVALID");
        wrongLenRes.ErrorDescription.Should().Contain("curve or coordinate parameters");

        // Zero-point (on-curve check)
        var zeroCoordHdr = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "EC",
                ["crv"] = "P-256",
                ["x"] = Base64UrlEncode(new byte[32]),
                ["y"] = Base64UrlEncode(new byte[32]),
            },
        })));
        var zeroCoordRes = await validatorDefault.ValidateAsync(Req($"{zeroCoordHdr}.e30.c2ln"));
        zeroCoordRes.IsValid.Should().BeFalse();
        zeroCoordRes.ErrorCode.Should().Be("DPOP_SIGNATURE_INVALID");

        // Non-object payload (signed with ECDSA so signature check passes and hits payload check!)
        var hdrOnlyB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk,
        })));
        var arrayPayloadSignInput = $"{hdrOnlyB64}.{Base64UrlEncode(Encoding.UTF8.GetBytes("[1,2]"))}";
        var arrayPayloadSig = Base64UrlEncode(ecdsa.SignData(Encoding.ASCII.GetBytes(arrayPayloadSignInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        (await validatorDefault.ValidateAsync(Req($"{arrayPayloadSignInput}.{arrayPayloadSig}"))).ErrorCode.Should().Be("DPOP_MALFORMED");

        // Missing HttpMethod when htm is present
        (await validatorDefault.ValidateAsync(Req(okProof, method: "   "))).ErrorCode.Should().Be("DPOP_METHOD_MISMATCH");

        // Expired iat check
        var expiredProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.AddMinutes(-15).ToUnixTimeSeconds());
        (await validatorDefault.ValidateAsync(Req(expiredProof))).ErrorCode.Should().Be("DPOP_PROOF_EXPIRED");

        // Non-numeric iat (signed with ECDSA)
        var badIatSignInput = $"{hdrOnlyB64}.{Base64UrlEncode(Encoding.UTF8.GetBytes("""{"jti":"j1","htm":"GET","htu":"https://api.example.com/orders","iat":"bad"}"""))}";
        var badIatSig = Base64UrlEncode(ecdsa.SignData(Encoding.ASCII.GetBytes(badIatSignInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        (await validatorDefault.ValidateAsync(Req($"{badIatSignInput}.{badIatSig}"))).ErrorCode.Should().Be("DPOP_PROOF_EXPIRED");

        // Access token / ath checks with exact ErrorCode & ErrorDescription
        var noRawTokenRes = await validatorDefault.ValidateAsync(Req(
            okProof,
            jkt: jkt,
            rawAccessToken: null,
            requireBinding: true,
            requireAth: true));
        noRawTokenRes.ErrorCode.Should().Be("DPOP_ACCESS_TOKEN_MISSING");
        noRawTokenRes.ErrorDescription.Should().Contain("extractable raw access token");

        var missingAthRes = await validatorDefault.ValidateAsync(Req(
            okProof,
            jkt: jkt,
            rawAccessToken: "raw-token-1",
            requireBinding: false,
            requireAth: true));
        missingAthRes.ErrorCode.Should().Be("DPOP_ATH_MISSING");
        missingAthRes.ErrorDescription.Should().Contain("mandatory 'ath'");

        var wrongAthProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds(), ath: "wrong-ath");
        var wrongAthRes = await validatorDefault.ValidateAsync(Req(
            wrongAthProof,
            rawAccessToken: "raw-token-1",
            requireAth: true));
        wrongAthRes.ErrorCode.Should().Be("DPOP_ATH_MISMATCH");
    }

    [Fact]
    public async Task DPoPProofValidator_UriNormalizationSchemesAndHosts_KillUriMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        var validator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(1000, timeProvider),
            Options.Create(new DPoPValidationOptions()),
            timeProvider);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);

        // http scheme works with matching http RequestUri (root path with no trailing slash in htu vs query+frag on ExpectedRequestUri)
        var httpMatchProof = CreateEs256Proof(ecdsa, jwk, "GET", "http://api.example.com", FixedNow.ToUnixTimeSeconds());
        var httpMatchRes = await validator.ValidateAsync(Req(httpMatchProof, "GET", "http://api.example.com?q=1#frag"));
        httpMatchRes.IsValid.Should().BeTrue();

        // Query / fragment / non-http / userinfo / unnormalized paths inside htu rejected
        foreach (var badHtu in new[]
        {
            "?q=1",
            "https://api.example.com/a?x=1",
            "https://api.example.com/a#frag",
            "ftp://api.example.com/a",
            "https://user@api.example.com/a",
            "https://api.example.com/a/../b",
            "https://api.example.com/a/./b",
            "https://api.example.com/a/.",
            "https://api.example.com/a/..",
        })
        {
            var p = CreateEs256Proof(ecdsa, jwk, "GET", badHtu, FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", badHtu))).IsValid.Should().BeFalse(badHtu);
        }

        // UserInfo & empty ExpectedRequestUri rejected
        var cleanProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/a", FixedNow.ToUnixTimeSeconds());
        (await validator.ValidateAsync(Req(cleanProof, "GET", "https://user@api.example.com/a"))).IsValid.Should().BeFalse();
        (await validator.ValidateAsync(Req(cleanProof, "GET", ""))).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_HeadersClaimsPathsAndCanonicalUri_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();

        var replayStore = new InMemoryDPoPReplayStore(1000, timeProvider);
        var validator = new DPoPProofValidator(replayStore, Options.Create(new DPoPValidationOptions()), timeProvider);

        // 1. Blank ProofHeaderName falls back to "DPoP"
        var mwBlankHdr = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions { ProofHeaderName = "   " }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctx1 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctx1.Request.Scheme = "https";
        ctx1.Request.Host = new HostString("api.example.com", 443);
        ctx1.Request.Method = "GET";
        ctx1.Request.Path = "/v1";
        ctx1.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctx1.Request.Headers["Authorization"] = "DPoP tok-c1";
        ctx1.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com/v1",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok-c1"));
        await mwBlankHdr.InvokeAsync(ctx1);
        ctx1.Response.StatusCode.Should().Be(StatusCodes.Status200OK);

        // 2. Empty StringValues ProofHeader count == 0 treated as missing proof on bound request -> 401
        var ctxEmptyHdr = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxEmptyHdr.Request.Scheme = "https";
        ctxEmptyHdr.Request.Host = new HostString("api.example.com");
        ctxEmptyHdr.Request.Method = "GET";
        ctxEmptyHdr.Request.Path = "/v1";
        ctxEmptyHdr.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxEmptyHdr.Request.Headers["DPoP"] = StringValues.Empty;
        await mwBlankHdr.InvokeAsync(ctxEmptyHdr);
        ctxEmptyHdr.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 3. Whitespace jkt claim -> 401 DPOP_CNF_MALFORMED (fail-closed)
        var mwWhitespaceJkt = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions()),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctxWhitespaceJkt = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxWhitespaceJkt.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", "   ")], "Test"));
        await mwWhitespaceJkt.InvokeAsync(ctxWhitespaceJkt);
        ctxWhitespaceJkt.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 4. Conflicting duplicate jkt claims -> 401
        var ctxConflictJkt = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxConflictJkt.Request.Scheme = "https";
        ctxConflictJkt.Request.Host = new HostString("api.example.com");
        ctxConflictJkt.Request.Method = "GET";
        ctxConflictJkt.Request.Path = "/v1";
        ctxConflictJkt.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", "aaa"), new Claim("jkt", "bbb")], "Test"));
        await mwBlankHdr.InvokeAsync(ctxConflictJkt);
        ctxConflictJkt.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 5a. Multiple Authorization headers where second starts with "DPoP " -> 401 DPOP_BEARER_DOWNGRADE_FORBIDDEN
        var ctxMultiAuthReject = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxMultiAuthReject.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        ctxMultiAuthReject.Request.Scheme = "https";
        ctxMultiAuthReject.Request.Host = new HostString("api.example.com");
        ctxMultiAuthReject.Request.Method = "GET";
        ctxMultiAuthReject.Request.Path = "/v1";
        ctxMultiAuthReject.Request.Headers["Authorization"] = new StringValues(["Bearer b1", "DPoP tok1"]);
        await mwBlankHdr.InvokeAsync(ctxMultiAuthReject);
        ctxMultiAuthReject.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 5b. http on non-default port 443 keeps :443!
        var ctxHttpPort443 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxHttpPort443.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxHttpPort443.Request.Scheme = "http";
        ctxHttpPort443.Request.Host = new HostString("api.example.com", 443);
        ctxHttpPort443.Request.Method = "GET";
        ctxHttpPort443.Request.Path = "/v1";
        ctxHttpPort443.Request.Headers["Authorization"] = "DPoP tok1";
        ctxHttpPort443.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "http://api.example.com:443/v1",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok1"));
        await mwBlankHdr.InvokeAsync(ctxHttpPort443);
        ctxHttpPort443.Response.StatusCode.Should().Be(StatusCodes.Status200OK);

        // https on port 80 keeps :80 + Authorization: DPoP (trimmed == "DPoP") triggers DPoP scheme
        var ctxHttpsPort80 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxHttpsPort80.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        ctxHttpsPort80.Request.Scheme = "https";
        ctxHttpsPort80.Request.Host = new HostString("api.example.com", 80);
        ctxHttpsPort80.Request.Method = "GET";
        ctxHttpsPort80.Request.Path = "/v1";
        ctxHttpsPort80.Request.Headers["Authorization"] = "DPoP";
        // Should fail because DPoP scheme requires extractable raw token / ath (proof has no ath)
        ctxHttpsPort80.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com:80/v1",
            FixedNow.ToUnixTimeSeconds());
        await mwBlankHdr.InvokeAsync(ctxHttpsPort80);
        ctxHttpsPort80.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // http on port 80 strips :80!
        var ctxHttpPort80 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxHttpPort80.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxHttpPort80.Request.Scheme = "http";
        ctxHttpPort80.Request.Host = new HostString("api.example.com", 80);
        ctxHttpPort80.Request.Method = "GET";
        ctxHttpPort80.Request.Path = "/v1";
        ctxHttpPort80.Request.Headers["Authorization"] = "DPoP tok80";
        ctxHttpPort80.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "http://api.example.com/v1",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok80"));
        await mwBlankHdr.InvokeAsync(ctxHttpPort80);
        ctxHttpPort80.Response.StatusCode.Should().Be(StatusCodes.Status200OK);

        // 6. QueryString token extraction with blank param name + allowed prefix vs disallowed prefix + duplicate query param
        var queryOpts = new DPoPValidationOptions
        {
            AllowQueryStringAccessToken = true,
            QueryStringTokenParameterName = "   ",
            CanonicalHost = "   ",
        };
        queryOpts.QueryStringTokenAllowedPathPrefixes.Add("/ws");

        var mwQuery = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(queryOpts),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        var ctxQueryOk = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxQueryOk.Request.Scheme = "https";
        ctxQueryOk.Request.Host = new HostString("api.example.com");
        ctxQueryOk.Request.Method = "GET";
        ctxQueryOk.Request.Path = "/ws/chat";
        ctxQueryOk.Request.QueryString = new QueryString("?access_token=qtok1");
        ctxQueryOk.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxQueryOk.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com/ws/chat",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("qtok1"));
        await mwQuery.InvokeAsync(ctxQueryOk);
        ctxQueryOk.Response.StatusCode.Should().Be(StatusCodes.Status200OK);

        var ctxQueryBadPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxQueryBadPath.Request.Scheme = "https";
        ctxQueryBadPath.Request.Host = new HostString("api.example.com");
        ctxQueryBadPath.Request.Method = "GET";
        ctxQueryBadPath.Request.Path = "/api/orders";
        ctxQueryBadPath.Request.QueryString = new QueryString("?access_token=qtok1");
        ctxQueryBadPath.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxQueryBadPath.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com/api/orders",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("qtok1"));
        await mwQuery.InvokeAsync(ctxQueryBadPath);
        ctxQueryBadPath.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        var ctxQueryDup = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxQueryDup.Request.Scheme = "https";
        ctxQueryDup.Request.Host = new HostString("api.example.com");
        ctxQueryDup.Request.Method = "GET";
        ctxQueryDup.Request.Path = "/ws/chat";
        ctxQueryDup.Request.QueryString = new QueryString("?access_token=a&access_token=b");
        ctxQueryDup.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxQueryDup.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com/ws/chat",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("a"));
        await mwQuery.InvokeAsync(ctxQueryDup);
        ctxQueryDup.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // Missing Host fail-closed
        var ctxNoHost = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNoHost.Request.Scheme = "https";
        ctxNoHost.Request.Method = "GET";
        ctxNoHost.Request.Path = "/v1";
        ctxNoHost.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxNoHost.Request.Headers["DPoP"] = "a.b.c";
        await mwBlankHdr.InvokeAsync(ctxNoHost);
        ctxNoHost.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task DistributedCacheDPoPReplayStore_BoundariesPrefixAndBarrierRelease_KillMutants()
    {
        var cache = new SpyDistributedCache();
        var storeDefault = new DistributedCacheDPoPReplayStore(cache, TimeProvider.System, keyPrefix: "   ");
        (await storeDefault.TryAcquireJtiAsync("jti-1", TimeSpan.FromMinutes(1))).Should().BeTrue();
        cache.LastSetKey.Should().Be("sec:dpop:jti:jti-1");

        // Zero TTL and whitespace JTI return false fail-closed
        (await storeDefault.TryAcquireJtiAsync("   ", TimeSpan.FromMinutes(1))).Should().BeFalse();
        (await storeDefault.TryAcquireJtiAsync("jti-2", TimeSpan.Zero)).Should().BeFalse();

        // Atomic backend overload with blank prefix + exception releases local barrier
        var backend = Substitute.For<IDistributedDPoPReplayBackend>();
        int call = 0;
        backend.TryStoreIfNotExistsAsync(Arg.Any<string>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                call++;
                if (call == 1)
                {
                    throw new InvalidOperationException("transient");
                }

                return Task.FromResult(true);
            });

        var atomicStore = new DistributedCacheDPoPReplayStore(backend, TimeProvider.System, keyPrefix: "   ");
        // Backend exception fails closed (returns false) AND releases local barrier so retry succeeds
        (await atomicStore.TryAcquireJtiAsync("jti-release", TimeSpan.FromMinutes(5))).Should().BeFalse();
        (await atomicStore.TryAcquireJtiAsync("jti-release", TimeSpan.FromMinutes(5))).Should().BeTrue();
    }

    [Fact]
    public void TmpfsSecretConfigurationProvider_BomWatchEventsAndDispose_KillMutants()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "tmpfs-r2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            // UTF-8 BOM vs partial/non-BOM headers & exact MaxSecretFileSizeBytes
            File.WriteAllBytes(Path.Combine(tempDir, "BomSecret"), [0xEF, 0xBB, 0xBF, (byte)'o', (byte)'k']);
            File.WriteAllBytes(Path.Combine(tempDir, "NonBom1"), [0xEF, 0xBB, (byte)'A', (byte)'B']);
            File.WriteAllBytes(Path.Combine(tempDir, "NonBom2"), [0xEF, (byte)'A', 0xBB, (byte)'B']);
            File.WriteAllBytes(Path.Combine(tempDir, "TwoBytes"), [(byte)'x', (byte)'y']);
            File.WriteAllBytes(Path.Combine(tempDir, "ExactMax"), [(byte)'1', (byte)'2', (byte)'3', (byte)'4', (byte)'5']);

            using var provider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                MaxSecretFileSizeBytes = 5,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(1),
            });
            provider.Load();
            provider.TryGet("BomSecret", out var bomVal).Should().BeTrue();
            bomVal.Should().Be("ok");
            provider.TryGet("ExactMax", out var exactVal).Should().BeTrue();
            exactVal.Should().Be("12345");
            provider.TryGet("NonBom1", out var nb1).Should().BeTrue();
            nb1!.Should().EndWith("AB");
            provider.TryGet("NonBom2", out var nb2).Should().BeTrue();
            nb2!.Should().EndWith("B");
            provider.TryGet("TwoBytes", out var tb).Should().BeTrue();
            tb.Should().Be("xy");

            // Created, Renamed, Deleted trigger reload tokens
            var t1 = provider.GetReloadToken();
            File.WriteAllText(Path.Combine(tempDir, "DynKey"), "d1");
            WaitUntil(() => t1.HasChanged);
            provider.TryGet("DynKey", out var d1).Should().BeTrue();
            d1.Should().Be("d1");

            var t2 = provider.GetReloadToken();
            File.Move(Path.Combine(tempDir, "DynKey"), Path.Combine(tempDir, "DynKeyRenamed"));
            WaitUntil(() => t2.HasChanged);
            provider.TryGet("DynKeyRenamed", out var d2).Should().BeTrue();
            d2.Should().Be("d1");

            var t3 = provider.GetReloadToken();
            File.Delete(Path.Combine(tempDir, "DynKeyRenamed"));
            WaitUntil(() => t3.HasChanged);
            provider.TryGet("DynKeyRenamed", out _).Should().BeFalse();

            // ReloadOnChange = true with empty DirectoryPath does not throw
            using var blankWatch = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = "   ",
                ReloadOnChange = true,
            });
            blankWatch.Load();

            // Dispose prevents further OnDirectoryChanged reloads
            provider.Dispose();
            var tAfterDispose = provider.GetReloadToken();
            File.WriteAllText(Path.Combine(tempDir, "AfterDispose"), "ignored");
            Thread.Sleep(50);
            tAfterDispose.HasChanged.Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task GenerationalPermissionCache_PrefixTtlL1PopulationAndTenantTrim_KillMutants()
    {
        var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new SpyDistributedCache();
        var snap = new PermissionSnapshot(
            IsPrincipalActive: true,
            IsContextActive: true,
            RoleCodes: ["Admin"],
            Permissions: new HashSet<string>(["orders:read"], StringComparer.OrdinalIgnoreCase),
            StepUpPermissions: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            PermissionsHash: "h1");

        var source = Substitute.For<IPermissionSnapshotSource>();
        source.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(_ => ValueTask.FromResult(snap));

        var cache = new GenerationalPermissionCache(
            source,
            l1,
            l2,
            Options.Create(new GenerationalPermissionCacheOptions
            {
                KeyPrefix = "   ",
                L1Ttl = TimeSpan.FromMinutes(2),
                L2Ttl = TimeSpan.FromMinutes(10),
                EpochTtl = TimeSpan.FromMinutes(30),
            }),
            logger: null);

        var keyNoTenant = new PermissionScopeKey(SecurityPlane.Control, "user-1", TenantId: "   ");
        var snap1 = await cache.GetEffectiveSnapshotAsync(keyNoTenant);
        snap1.Permissions.Should().Contain("orders:read");
        l2.RecordedSets.Keys.Should().Contain(k => k.Contains("sec:perms", StringComparison.Ordinal));
        l2.RecordedSets.Keys.Should().NotContain(k => k.Contains("|epoch|tenant|", StringComparison.Ordinal));
        l2.RecordedOptions.Values.Should().Contain(o => o.AbsoluteExpirationRelativeToNow == TimeSpan.FromMinutes(10));

        // Second instance with empty L1 hits L2 and populates its own L1 cache
        var l1Second = new MemoryCache(new MemoryCacheOptions());
        var cacheSecond = new GenerationalPermissionCache(
            source,
            l1Second,
            l2,
            Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "  " }));

        source.ClearReceivedCalls();
        var snapFromL2 = await cacheSecond.GetEffectiveSnapshotAsync(keyNoTenant);
        snapFromL2.Permissions.Should().Contain("orders:read");
        await source.DidNotReceive().ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        // Remove L2 data keys while keeping epochs; next read MUST hit l1Second without calling L2 data or source
        foreach (var k in new List<string>(l2.RecordedSets.Keys))
        {
            if (k.StartsWith("l2|", StringComparison.Ordinal))
            {
                await l2.RemoveAsync(k);
            }
        }

        var snapFromPopulatedL1 = await cacheSecond.GetEffectiveSnapshotAsync(keyNoTenant);
        snapFromPopulatedL1.Permissions.Should().Contain("orders:read");
        await source.DidNotReceive().ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        // TenantId trimmed & L2 key includes tenant segment
        var keyTenant = new PermissionScopeKey(SecurityPlane.Tenant, "user-2", TenantId: " tenant-a ");
        await cache.GetEffectiveSnapshotAsync(keyTenant);
        l2.RecordedSets.Keys.Should().Contain(k => k.Contains("|8:tenant-a|", StringComparison.Ordinal));

        // Corrupt L2 payload with non-string hash -> TryDeserializeSnapshot ignores bad hash and recomputes
        var badHashBytes = Encoding.UTF8.GetBytes("""{"pa":true,"ca":true,"roles":[],"perms":["p1"],"stepUp":[],"hash":123}""");
        GenerationalPermissionCache.TryDeserializeSnapshot(badHashBytes, out var parsedBadHash).Should().BeTrue();
        parsedBadHash.PermissionsHash.Should().Be(PermissionSnapshot.ComputePermissionsHash(parsedBadHash.Permissions));

        // Empty L2 byte[] falls back to source
        foreach (var k in new List<string>(l2.RecordedSets.Keys))
        {
            if (k.StartsWith("l2|", StringComparison.Ordinal))
            {
                l2.RecordedSets[k] = [];
            }
        }

        var l1Third = new MemoryCache(new MemoryCacheOptions());
        var cacheThird = new GenerationalPermissionCache(source, l1Third, l2);
        (await cacheThird.GetEffectiveSnapshotAsync(keyTenant)).Permissions.Should().Contain("orders:read");

        // InvalidateLocalGeneration bumps generation & InvalidatePrincipal/Tenant with blank prefix
        cache.InvalidateLocalGeneration();
        await cache.InvalidatePrincipalAsync("user-1");
        await cache.InvalidateTenantAsync("tenant-a");
        l2.RecordedSets.Keys.Should().Contain(k => k.Contains("|epoch|principal|", StringComparison.Ordinal));
        l2.RecordedSets.Keys.Should().Contain(k => k.Contains("|epoch|tenant|", StringComparison.Ordinal));
        l2.RecordedOptions.Values.Should().Contain(o => o.AbsoluteExpirationRelativeToNow == TimeSpan.FromMinutes(30));
    }

    [Fact]
    public async Task SecurityPlaneAuthorizationHandler_AllGuardsDuplicateScopesAndFallback_KillMutants()
    {
        var accessor = new HttpContextAccessor();
        var handler = new SecurityPlaneAuthorizationHandler(accessor);

        // 1. Authenticated user with unsupported ExpectedPlane == SecurityPlane.None fails
        var httpInvalidPlane = new DefaultHttpContext();
        var ctxInvalidPlane = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.None)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "tenant")], "Test")),
            httpInvalidPlane);
        await ((IAuthorizationHandler)handler).HandleAsync(ctxInvalidPlane);
        ctxInvalidPlane.HasFailed.Should().BeTrue();
        httpInvalidPlane.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);

        // 2. plane = "none" fails via accessor HttpContext fallback
        var httpNonePlane = new DefaultHttpContext();
        accessor.HttpContext = httpNonePlane;
        var ctxNonePlane = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "none"), new Claim("tenant_id", "t1")], "Test")),
            null);
        await ((IAuthorizationHandler)handler).HandleAsync(ctxNonePlane);
        ctxNonePlane.HasFailed.Should().BeTrue();
        httpNonePlane.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);

        // 3. Duplicate matching GUID tenant_id claims succeed
        var guidStr = "11111111-1111-1111-1111-111111111111";
        var ctxDupGuid = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false)],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("plane", "tenant"), new Claim("tenant_id", guidStr), new Claim("tenant_id", guidStr.ToUpperInvariant())],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(ctxDupGuid);
        ctxDupGuid.HasSucceeded.Should().BeTrue();

        // 4. Duplicate matching non-GUID tenant_id claims succeed
        var ctxDupStr = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false)],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("plane", "tenant"), new Claim("tenant_id", "slug-1"), new Claim("tenant_id", "slug-1")],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(ctxDupStr);
        ctxDupStr.HasSucceeded.Should().BeTrue();

        // 5. Non-GUID then GUID tenant_id conflicts -> fails
        var ctxMixedConflict = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false)],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("plane", "tenant"), new Claim("tenant_id", "slug-1"), new Claim("tenant_id", guidStr)],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(ctxMixedConflict);
        ctxMixedConflict.HasFailed.Should().BeTrue();

        // 6. When RequireCompanyScope: false, a contaminated/blank company_id still fails
        var ctxBadOptionalCompany = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false)],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("plane", "tenant"), new Claim("tenant_id", "t1"), new Claim("company_id", "   ")],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(ctxBadOptionalCompany);
        ctxBadOptionalCompany.HasFailed.Should().BeTrue();

        // 7. Missing tenant_id completely on Tenant plane fails
        var ctxNoTenant = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "tenant")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(ctxNoTenant);
        ctxNoTenant.HasFailed.Should().BeTrue();
    }

    [Fact]
    public async Task TokenUseAndAssuranceAndSafeMultiScheme_KillRemainingMutants()
    {
        var accessor = new HttpContextAccessor();
        var handler = new TokenUseAuthorizationHandler(accessor);

        var httpMissing = new DefaultHttpContext();
        accessor.HttpContext = httpMissing;
        var emptyScopeCtx = new AuthorizationHandlerContext(
            [new TokenUseRequirement("   ")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            null);
        await ((IAuthorizationHandler)handler).HandleAsync(emptyScopeCtx);
        emptyScopeCtx.HasFailed.Should().BeTrue();
        httpMissing.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);

        // Two identical token_use claims + empty token_use claim + empty scope/amr claims succeed
        var dupOkCtx = new AuthorizationHandlerContext(
            [new TokenUseRequirement("orders:read")],
            new ClaimsPrincipal(new ClaimsIdentity(
                [
                    new Claim("token_use", "   "),
                    new Claim("token_use", "orders:read"),
                    new Claim("token_use", "orders:read"),
                    new Claim("scope", "   "),
                    new Claim("amr", "   "),
                ],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(dupOkCtx);
        dupOkCtx.HasSucceeded.Should().BeTrue();

        // Pre-auth endpoint allows matching pre_auth token & amr
        var preAuthAllowedCtx = new AuthorizationHandlerContext(
            [new TokenUseRequirement("pre_auth:mfa")],
            new ClaimsPrincipal(new ClaimsIdentity(
                [
                    new Claim("pre_auth_scope", "pre_auth:mfa"),
                    new Claim("scope", "pre_auth:mfa"),
                    new Claim("amr", "pre_auth_step"),
                ],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)handler).HandleAsync(preAuthAllowedCtx);
        preAuthAllowedCtx.HasSucceeded.Should().BeTrue();

        // Context.Resource takes precedence over _httpContextAccessor when provided
        var resHttp = new DefaultHttpContext();
        accessor.HttpContext = new DefaultHttpContext();
        var resPrecCtx = new AuthorizationHandlerContext(
            [new TokenUseRequirement("orders:read")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            resHttp);
        await ((IAuthorizationHandler)handler).HandleAsync(resPrecCtx);
        resPrecCtx.HasFailed.Should().BeTrue();
        resHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);

        // AssuranceLevelAuthorizationHandler: resource HttpContext takes precedence over accessor
        var assHandler = new AssuranceLevelAuthorizationHandler(accessor);
        var assResHttp = new DefaultHttpContext();
        accessor.HttpContext = new DefaultHttpContext();
        var assCtx = new AuthorizationHandlerContext(
            [new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            assResHttp);
        await ((IAuthorizationHandler)assHandler).HandleAsync(assCtx);
        assCtx.HasFailed.Should().BeTrue();
        assResHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.StepUpMfaRequired);

        // SafeMultiSchemeAuthorizationResultHandler: non-challenged Forbidden with 2 schemes & single-scheme Challenge
        var safeOpts = Options.Create(new SafeAuthorizationResultHandlerOptions());
        var safeHandler = new SafeMultiSchemeAuthorizationResultHandler(safeOpts);
        var ctxForbidden = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await safeHandler.HandleAsync(
            _ => Task.CompletedTask,
            ctxForbidden,
            new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1", "S2"]),
            PolicyAuthorizationResult.Forbid());
        ctxForbidden.Response.StatusCode.Should().Be(403);

        var authMock = Substitute.For<IAuthenticationService>();
        var spAuth = new ServiceCollection().AddSingleton(authMock).BuildServiceProvider();
        var ctxSingleChallenge = new DefaultHttpContext { RequestServices = spAuth, Response = { Body = new MemoryStream() } };
        await safeHandler.HandleAsync(
            _ => Task.CompletedTask,
            ctxSingleChallenge,
            new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1"]),
            PolicyAuthorizationResult.Challenge());
        await authMock.Received(1).ChallengeAsync(ctxSingleChallenge, "S1", null);
    }

    [Fact]
    public async Task ZeroTrustAuthorizationHandler_ContextFactoryPathsAndClaims_KillMutants()
    {
        var accessor = new HttpContextAccessor();
        var denyList = Substitute.For<ITokenDenyList>();
        denyList.IsTokenDeniedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        denyList.IsPrincipalDeniedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        AbacContext? lastCtx = null;
        var engine = Substitute.For<IAbacPolicyEngine>();
        engine.EvaluateFailClosed(
                Arg.Do<AbacContext>(c => lastCtx = c),
                Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(ci =>
            {
                var c = ci.Arg<AbacContext>();
                return c.TryGet<string>(AbacAttributeCategory.Environment, "Path", out var p) && Equals(p, "/custom-path")
                    ? AbacDecision.Permit("ok")
                    : AbacDecision.Deny("wrong-path");
            });

        // 1. Both "sub" and NameIdentifier -> "sub" wins! Plus HttpContext Path from Resource, plus duplicate identical tenant_id
        var h1 = new ZeroTrustAuthorizationHandler(engine, null, tokenDenyList: denyList, httpContextAccessor: accessor);
        var http1 = new DefaultHttpContext();
        http1.Request.Path = "/custom-path";
        var ctx1 = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.NameIdentifier, "nameid-loses"),
                    new Claim("sub", "sub-wins"),
                    new Claim("tenant_id", "t1"),
                    new Claim("tenant_id", "t1"),
                ],
                "Test")),
            http1);
        await ((IAuthorizationHandler)h1).HandleAsync(ctx1);
        ctx1.HasSucceeded.Should().BeTrue();
        lastCtx.Should().NotBeNull();
        lastCtx!.TryGet<string>(AbacAttributeCategory.Subject, "Id", out var subjId).Should().BeTrue();
        subjId.Should().Be("sub-wins");

        // 2. RequireTokenId with whitespace jti fails!
        var reqJti = new ZeroTrustRequirement("read", "orders") { RequireTokenId = true };
        var ctxBlankJti = new AuthorizationHandlerContext(
            [reqJti],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "sub-wins"), new Claim("jti", "   ")], "Test")),
            http1);
        await ((IAuthorizationHandler)h1).HandleAsync(ctxBlankJti);
        ctxBlankJti.HasFailed.Should().BeTrue();
        http1.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);

        // 3. Fallback to _httpContextAccessor when context.Resource is null
        var httpFallback = new DefaultHttpContext();
        httpFallback.Request.Path = string.Empty;
        accessor.HttpContext = httpFallback;
        var ctxFallback = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "sub-wins")], "Test")),
            null);
        await ((IAuthorizationHandler)h1).HandleAsync(ctxFallback);
        ctxFallback.HasFailed.Should().BeTrue();
        httpFallback.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.PermissionRevoked);
    }

    [Fact]
    public void RequestSecurityContext_IdentityBridge_And_NullByteConverter_KillRemainingMutants()
    {
        // RequestSecurityContext with NameIdentifier fallback, whitespace scp, conflicting sub
        var http = new DefaultHttpContext();
        http.User = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, "nid-1"),
                new Claim("scp", "  read  write  "),
                new Claim("scp", "   "),
            ],
            "Test"));
        var rsc = new RequestSecurityContext(new HttpContextAccessor { HttpContext = http });
        rsc.ActorId.Should().Be("nid-1");
        rsc.HasScope("read").Should().BeTrue();
        rsc.HasScope("write").Should().BeTrue();

        var httpConflict = new DefaultHttpContext();
        httpConflict.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "s1"), new Claim("sub", "s2")],
            "Test"));
        var rscConflict = new RequestSecurityContext(new HttpContextAccessor { HttpContext = httpConflict });
        rscConflict.ActorId.Should().BeNull();

        // IdentityPasswordHasherBridge legacy PBKDF2 boundary checks
        var bridge = new IdentityPasswordHasherBridge<object>(LegacyPbkdf2PasswordHasher.Default);

        // Non-$ hash that fails Argon2 verification must NOT fall through to legacy PBKDF2 check
        bridge.VerifyHashedPassword(new object(), "plain-not-b64-not-phc", "secret")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // Exact boundary 1024 vs > 1024
        bridge.VerifyHashedPassword(new object(), new string('A', 1025), "secret")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // Invalid length < 13 bytes
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String(new byte[12]), "secret")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // v3 header with exact IdentityV3MinPayloadLength + saltLength == bytesWritten (0 subkey bytes!) -> Failed
        var v3ZeroSubkey = new byte[13 + 16];
        v3ZeroSubkey[0] = 0x01;
        v3ZeroSubkey[4] = 0x01;
        v3ZeroSubkey[8] = 0x01;
        v3ZeroSubkey[12] = 16;
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String(v3ZeroSubkey), "secret")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // NullByteSanitizingStringJsonConverter null guards & exact messages
        var conv = new NullByteSanitizingStringJsonConverter();
        Assert.Throws<ArgumentNullException>(() => conv.Write(null!, "abc", new JsonSerializerOptions()));
        Assert.Throws<ArgumentNullException>(() => conv.WriteAsPropertyName(null!, "abc", new JsonSerializerOptions()));
        using var ms = new MemoryStream();
        using var writer = new Utf8JsonWriter(ms);
        Assert.Throws<ArgumentNullException>(() => conv.WriteAsPropertyName(writer, null!, new JsonSerializerOptions()));

        var readerBytes = Encoding.UTF8.GetBytes("null");
        Assert.Throws<JsonException>(() =>
        {
            var reader = new Utf8JsonReader(readerBytes);
            reader.Read();
            conv.ReadAsPropertyName(ref reader, typeof(string), new JsonSerializerOptions());
        }).Message.Should().Contain("cannot be null");
    }

    [Fact]
    public async Task DenyList_ApiKeyMiddlewareAndHandler_SecurityHeaders_Kestrel_And_DI_KillMutants()
    {
        // 1. DistributedCacheFailClosedTokenDenyList blank prefixes fall back to exact defaults
        var spyCache = new SpyDistributedCache();
        var denyList = new DistributedCacheFailClosedTokenDenyList(
            spyCache,
            tokenKeyPrefix: "   ",
            principalKeyPrefix: "   ",
            logger: null);
        await denyList.DenyTokenAsync("j1", TimeSpan.FromMinutes(1));
        await denyList.DenyPrincipalAsync("u1", TimeSpan.FromMinutes(1));
        spyCache.RecordedSets.Keys.Should().Contain("token_deny:j1");
        spyCache.RecordedSets.Keys.Should().Contain("user_deny:u1");

        // 2. ApiKeyAuthenticationMiddleware & Handler boundaries
        var optsMw = new ApiKeyAuthenticationOptions { UseProblemDetailsResponses = true };
        optsMw.AllowedHeaderPathPrefixes.Add("/v1/");
        bool nextCalled = false;
        var mw = new ApiKeyAuthenticationMiddleware(
            _ =>
            {
                nextCalled = true;
                return Task.CompletedTask;
            },
            Options.Create(optsMw));
        var validator = Substitute.For<IApiKeyValidator>();

        // Empty path with AllowedHeaderPathPrefixes fails IsCustomHeaderAllowedForPath -> 401
        var ctxEmptyPath = new DefaultHttpContext();
        ctxEmptyPath.Request.Path = PathString.Empty;
        ctxEmptyPath.Request.Headers["X-Api-Key"] = "key1";
        ctxEmptyPath.Response.Body = new MemoryStream();
        await mw.InvokeAsync(ctxEmptyPath, validator);
        nextCalled.Should().BeFalse();
        ctxEmptyPath.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        using (var pd = ReadJsonDoc(ctxEmptyPath.Response.Body))
        {
            pd.RootElement.GetProperty("instance").GetString().Should().Be("/");
        }

        // Empty X-Api-Key header (Count == 0) + unavailable store -> 503 with exact instance path
        var ctxUnavailable = new DefaultHttpContext();
        ctxUnavailable.Request.Path = "/v1/orders";
        ctxUnavailable.Request.Headers["X-Api-Key"] = StringValues.Empty;
        ctxUnavailable.Request.Headers["Authorization"] = "ApiKey k123";
        ctxUnavailable.Response.Body = new MemoryStream();
        validator.ValidateApiKeyAsync("k123", Arg.Any<IPAddress?>(), Arg.Any<CancellationToken>())
            .Returns<EricksonLopez.Result.Result<ApiKey>>(_ => throw new TokenRevocationStoreUnavailableException("down"));
        await mw.InvokeAsync(ctxUnavailable, validator);
        ctxUnavailable.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        using (var pd503 = ReadJsonDoc(ctxUnavailable.Response.Body))
        {
            pd503.RootElement.GetProperty("instance").GetString().Should().Be("/v1/orders");
        }

        // ApiKeyAuthenticationHandler with empty headers + unavailable store sets InfrastructureUnavailableItemKey
        var spHandler = new ServiceCollection().BuildServiceProvider();
        var authHandler = new ApiKeyAuthenticationHandler(
            new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { RequireApiKey = false }),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            validator);
        var handlerCtx = new DefaultHttpContext { RequestServices = spHandler };
        handlerCtx.Request.Headers["X-Api-Key"] = StringValues.Empty;
        handlerCtx.Request.Headers["Authorization"] = StringValues.Empty;
        await authHandler.InitializeAsync(
            new AuthenticationScheme("ApiKey", null, typeof(ApiKeyAuthenticationHandler)),
            handlerCtx);
        var noResult = await authHandler.AuthenticateAsync();
        noResult.None.Should().BeTrue();

        var authHandlerUnavail = new ApiKeyAuthenticationHandler(
            new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { RequireApiKey = false }),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            validator);
        var handlerCtxUnavail = new DefaultHttpContext { RequestServices = spHandler };
        handlerCtxUnavail.Request.Headers["X-Api-Key"] = "k-unavail";
        validator.ValidateApiKeyAsync("k-unavail", Arg.Any<IPAddress?>(), Arg.Any<CancellationToken>())
            .Returns<ValueTask<EricksonLopez.Result.Result<ApiKey>>>(_ => throw new TokenRevocationStoreUnavailableException("down"));
        await authHandlerUnavail.InitializeAsync(
            new AuthenticationScheme("ApiKey", null, typeof(ApiKeyAuthenticationHandler)),
            handlerCtxUnavail);
        var failUnavail = await authHandlerUnavail.AuthenticateAsync();
        failUnavail.Succeeded.Should().BeFalse();
        handlerCtxUnavail.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);

        // 3. SecurityHeadersMiddleware constructor validates mutated header options via backing fields
        foreach (var propName in new[]
        {
            nameof(SecurityHeadersOptions.ContentSecurityPolicy),
            nameof(SecurityHeadersOptions.StrictTransportSecurity),
            nameof(SecurityHeadersOptions.XContentTypeOptions),
            nameof(SecurityHeadersOptions.XFrameOptions),
            nameof(SecurityHeadersOptions.ReferrerPolicy),
            nameof(SecurityHeadersOptions.PermissionsPolicy),
            nameof(SecurityHeadersOptions.XPermittedCrossDomainPolicies),
        })
        {
            var optsBad = new SecurityHeadersOptions();
            var fieldName = "_" + char.ToLowerInvariant(propName[0]) + propName[1..];
            var backingField = typeof(SecurityHeadersOptions).GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic);
            backingField.Should().NotBeNull(fieldName);
            backingField!.SetValue(optsBad, "bad\r\nheader");
            Assert.Throws<ArgumentException>(() => new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(optsBad)));
        }

        // 4. KestrelDualPortExtensions InternalS2SPort = 65535 + missing CertificatePath throws FileNotFoundException
        var kOptsMissingCert = new KestrelPerimeterOptions
        {
            Enabled = true,
            PublicPort = 8080,
            InternalS2SPort = 65535,
            CertificatePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".pfx"),
        };
        Assert.Throws<FileNotFoundException>(() =>
            KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), kOptsMissingCert));

        // 5. AspNetCoreSecurityExtensions: isolated service registration checks per extension method
        using (var p1 = new ServiceCollection().AddSecurityAspNetCore().BuildServiceProvider())
        {
            p1.GetRequiredService<IHttpContextAccessor>().Should().NotBeNull();
        }

        using (var p2 = new ServiceCollection().AddZeroTrustMultiPlaneAuthorization().BuildServiceProvider())
        {
            p2.GetRequiredService<IHttpContextAccessor>().Should().NotBeNull();
            p2.GetRequiredService<IOptions<SafeAuthorizationResultHandlerOptions>>().Value.Should().NotBeNull();
        }

        using (var p3 = new ServiceCollection().AddFailClosedTokenDenyList().AddDistributedMemoryCache().AddLogging().BuildServiceProvider())
        {
            p3.GetRequiredService<ITokenDenyList>().Should().BeOfType<DistributedCacheFailClosedTokenDenyList>();
        }

        using (var p4 = new ServiceCollection().AddDPoPValidation().BuildServiceProvider())
        {
            p4.GetRequiredService<IOptions<DPoPValidationOptions>>().Value.Should().NotBeNull();
            p4.GetRequiredService<TimeProvider>().Should().BeSameAs(TimeProvider.System);
        }

        using (var p5 = new ServiceCollection().AddDistributedDPoPReplayStore().AddDistributedMemoryCache().AddLogging().BuildServiceProvider())
        {
            p5.GetRequiredService<TimeProvider>().Should().BeSameAs(TimeProvider.System);
            p5.GetRequiredService<IDPoPReplayStore>().Should().BeOfType<DistributedCacheDPoPReplayStore>();
        }

        using (var p6 = new ServiceCollection().AddDistributedDPoPReplayStore<StubAtomicReplayBackend>().AddLogging().BuildServiceProvider())
        {
            p6.GetRequiredService<TimeProvider>().Should().BeSameAs(TimeProvider.System);
            p6.GetRequiredService<IDPoPReplayStore>().Should().BeOfType<DistributedCacheDPoPReplayStore>();
        }

        using (var p7 = new ServiceCollection().AddGenerationalPermissionCache().BuildServiceProvider())
        {
            p7.GetRequiredService<IOptions<GenerationalPermissionCacheOptions>>().Value.Should().NotBeNull();
        }
    }

    private static Dictionary<string, string> ExportEcJwk(ECDsa ecdsa)
    {
        var p = ecdsa.ExportParameters(includePrivateParameters: false);
        return new Dictionary<string, string>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(p.Q.X!),
            ["y"] = Base64UrlEncode(p.Q.Y!),
        };
    }

    private static string CreateEs256Proof(
        ECDsa ecdsa,
        Dictionary<string, string> jwk,
        string htm,
        string htu,
        long iat,
        string? jti = null,
        string? ath = null)
    {
        var hdrJson = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk,
        });

        var payload = new Dictionary<string, object>
        {
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
            ["htm"] = htm,
            ["htu"] = htu,
            ["iat"] = iat,
        };
        if (ath is not null)
        {
            payload["ath"] = ath;
        }

        var payJson = JsonSerializer.Serialize(payload);
        var signingInput = Base64UrlEncode(Encoding.UTF8.GetBytes(hdrJson)) + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(payJson));
        var sig = ecdsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return signingInput + "." + Base64UrlEncode(sig);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static JsonDocument ReadJsonDoc(Stream stream)
    {
        stream.Position = 0;
        return JsonDocument.Parse(stream);
    }

    private static void WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (DateTime.UtcNow < deadline && !condition())
        {
            Thread.Sleep(15);
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    private sealed class FixedOptionsMonitor<TOptions>(TOptions value) : IOptionsMonitor<TOptions>
    {
        public TOptions CurrentValue => value;

        public TOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<TOptions, string?> listener) => null;
    }

    private sealed class SpyReplayStore : IDPoPReplayStore
    {
        public TimeSpan? LastTtl { get; private set; }

        public ValueTask<bool> TryAcquireJtiAsync(string jti, TimeSpan ttl, CancellationToken cancellationToken = default)
        {
            LastTtl = ttl;
            return ValueTask.FromResult(true);
        }
    }

    private sealed class SpyDistributedCache : IDistributedCache
    {
        public Dictionary<string, byte[]> RecordedSets { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, DistributedCacheEntryOptions> RecordedOptions { get; } = new(StringComparer.Ordinal);

        public string? LastSetKey { get; private set; }

        public byte[]? Get(string key) => RecordedSets.TryGetValue(key, out var val) ? val : null;

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(Get(key));

        public void Refresh(string key)
        {
        }

        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;

        public void Remove(string key) => RecordedSets.Remove(key);

        public Task RemoveAsync(string key, CancellationToken token = default)
        {
            Remove(key);
            return Task.CompletedTask;
        }

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            LastSetKey = key;
            RecordedSets[key] = value;
            RecordedOptions[key] = options;
        }

        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            Set(key, value, options);
            return Task.CompletedTask;
        }
    }

    private sealed class StubAtomicReplayBackend : IDistributedDPoPReplayBackend
    {
        public Task<bool> TryStoreIfNotExistsAsync(string key, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }
}
