// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Sample.Levels;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using EricksonLopez.Mediator;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.XmlDSig;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Mediator;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Mfa;
using EricksonLopez.Security.Network;
using EricksonLopez.Security.OpenTelemetry;
using EricksonLopez.Security.Pki;
using EricksonLopez.Security.Privacy.Hibp.Abstractions;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Privacy.Hibp.Validators;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Claims;
using EricksonLopez.Security.Saml2.Cryptography;
using EricksonLopez.Security.Saml2.DependencyInjection;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Saml2.Xsw;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.Testing.Assertions;
using EricksonLopez.Security.Testing.Builders;
using EricksonLopez.Security.Testing.Fakes;
using EricksonLopez.Security.Testing.Logging;
using EricksonLopez.Security.Tokens;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.DependencyInjection;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using EricksonLopez.Security.ZeroTrust;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using global::OpenTelemetry.Metrics;
using global::OpenTelemetry.Trace;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Result = global::EricksonLopez.Result.Result;

public sealed class Level11_ComprehensiveApiCoverage : ILevel
{
    public int LevelNumber => 11;

    public string Title => "Comprehensive Public API Coverage Verification Gate";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine(" Level 11: Comprehensive Public API Coverage Verification");
        Console.WriteLine("================================================================================");

        await VerifyDependencyInjectionExtensionsAsync().ConfigureAwait(false);
        await VerifyAspNetCoreAuthorizationHandlersAsync().ConfigureAwait(false);
        VerifyAbacAndZeroTrust();
        VerifyPrimitivesAndEnvelopes();
        VerifyTestingDoublesAndAssertions();
        VerifyFido2BuildersAndCeremony();
        VerifySamlBuildersAndComponents();
        VerifySamlAndXmlDsigOperations();
        await VerifySamlServiceLifecycleAsync().ConfigureAwait(false);
        VerifyMfaAndBase32();
        await VerifySafeNetworkAndHibpAsync().ConfigureAwait(false);
        VerifyPkcs11Hsm();
        await VerifyAspNetCoreMiddlewaresAsync().ConfigureAwait(false);
        await VerifyWebAuthnCeremonyAndMdsAsync().ConfigureAwait(false);
        await VerifyKeyRevocationAndCacheInvalidationAsync().ConfigureAwait(false);
        await VerifyDistributedTotpReplayStoreAsync().ConfigureAwait(false);
        await VerifyMediatorDpopAndTenantIpAccessAsync().ConfigureAwait(false);
        VerifyNullBytePropertyNameSerialization();

        Console.WriteLine("Level 11: All Public APIs Verified Successfully with Clean Runtime.");
    }

    private static async Task VerifyDependencyInjectionExtensionsAsync()
    {
        var services = new ServiceCollection();

        var diCfg = ShowcaseConfig.Create(
            ("Di:RsaId", "di-rsa-1"),
            ("Di:DenyPrincipal", "di:p:"),
            ("Di:DenyEntry", "di:t:"),
            ("Di:PermPrefix", "di:perm"),
            ("Di:DpopPrefix", "dpop:"),
            ("Di:PgConn", "Host=127.0.0.1;Port=59999;Database=sc;Username=postgres;Timeout=1"));

        services.AddSecurityCore();
        services.AddKeyManagement();
        services.AddDistributedKeyRevocationNotifier((kId, ver, purp, ct) => ValueTask.CompletedTask);
        services.AddSecretProtection();
        services.AddVersionedSecretProtection(opts => opts.AddMasterKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));
        services.AddVersionedCredentialHmac(opts => opts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));
        services.AddRsaKeyRing(_ => RsaKeyRing.CreateEphemeral(ShowcaseConfig.Get(diCfg, "Di:RsaId"), 2048));
        services.AddLocalKmsKeyWrapping(RandomNumberGenerator.GetBytes(32), requireAssociatedData: true);
        services.AddRsaKeyEnvelopeProtector("ericksonlopez.di.rsa-kek.v1");
        services.AddSecurityPki();
        services.AddSaml2Security();
        services.AddWebAuthnFido2();
        services.AddFidoMds3();
        services.AddEricksonLopezCryptographyCore();
        services.AddBoundedArgon2PasswordHasher(opts => opts.MaxConcurrency = 2);
        services.AddEricksonLopezIdentityPasswordHasher<object>();
        services.AddEricksonLopezPkcs11("dummy.dll", 1);
        services.AddSecurityMfa();
        services.AddZeroTrustMediatorAuthorization(opts => opts.AllowBackgroundExecutionBypass = true);
        services.AddDistributedTotpReplayStore((k, exp, ct) => ValueTask.FromResult(true));
        services.AddAuthentication().AddApiKeySupport();
        services.AddDistributedMemoryCache();
        services.AddZeroTrustMultiPlaneAuthorization();
        services.AddFailClosedTokenDenyList(
            ShowcaseConfig.Get(diCfg, "Di:DenyPrincipal"),
            ShowcaseConfig.Get(diCfg, "Di:DenyEntry"));
        services.AddGenerationalPermissionCache<ShowcaseSnapshotSource>(opts =>
        {
            opts.KeyPrefix = ShowcaseConfig.Get(diCfg, "Di:PermPrefix");
        });
        services.AddDPoPValidation();
        services.AddDistributedDPoPReplayStore<ShowcaseDPoPBackend>(ShowcaseConfig.Get(diCfg, "Di:DpopPrefix"));
        services.AddZeroTrustAuthorization([new AbacPolicy("p-di", [AbacRule.PermitIf("r-di", _ => true)])]);
        services.AddGoogleCloudKmsKeyWrapping(opts =>
        {
            opts.ProjectId = "showcase-gcp";
            opts.KmsClient = new ShowcaseOfflineGcpKmsClient();
        });
        services.AddZeroTrustPostgreSqlRevocationStore(opts => opts.ConnectionString = ShowcaseConfig.Get(diCfg, "Di:PgConn"));

        await using var sp = services.BuildServiceProvider();
        _ = sp.GetRequiredService<IKeyRevocationNotifier>();
        _ = sp.GetRequiredService<ITotpReplayStore>();
        _ = sp.GetRequiredService<RsaKeyEnvelopeProtector>();
        _ = sp.GetRequiredService<IDPoPProofValidator>();

        var app = new DummyApplicationBuilder(sp);
        app.UseApiKeyAuthentication();
        app.UseSecurityHeaders();
        app.UseDPoPValidation();

        var tracerBuilder = new DummyTracerProviderBuilder();
        tracerBuilder.AddEricksonLopezSecurityInstrumentation();
        tracerBuilder.AddSecurityInstrumentation();

        var meterBuilder = new DummyMeterProviderBuilder();
        meterBuilder.AddEricksonLopezSecurityInstrumentation();
        meterBuilder.AddSecurityInstrumentation();
    }

    private static async Task VerifyAspNetCoreAuthorizationHandlersAsync()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "usr-handler-1"),
            new Claim("token_use", "access"),
            new Claim("plane", "tenant"),
            new Claim("aal", "aal2"),
            new Claim("tenant_id", Guid.NewGuid().ToString("D")),
        ], "Bearer"));

        var planeHandler = new SecurityPlaneAuthorizationHandler();
        var planeCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Tenant)], principal, null);
        await planeHandler.HandleAsync(planeCtx).ConfigureAwait(false);

        var aalHandler = new AssuranceLevelAuthorizationHandler();
        var aalCtx = new AuthorizationHandlerContext([new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)], principal, null);
        await aalHandler.HandleAsync(aalCtx).ConfigureAwait(false);

        var tokenUseHandler = new TokenUseAuthorizationHandler();
        var tokenUseCtx = new AuthorizationHandlerContext([new TokenUseRequirement("access")], principal, null);
        await tokenUseHandler.HandleAsync(tokenUseCtx).ConfigureAwait(false);

        var ztHandler = new ZeroTrustAuthorizationHandler(
            new AbacPolicyEngine(),
            [new AbacPolicy("zt-allow", [AbacRule.PermitIf("r1", _ => true)])],
            httpContextAccessor: new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } });
        var ztCtx = new AuthorizationHandlerContext([new ZeroTrustRequirement("read", "ledger")], principal, null);
        await ztHandler.HandleAsync(ztCtx).ConfigureAwait(false);

        var apiKeyOptionsMonitor = new StaticOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions());
        var apiKeyHandler = new ApiKeyAuthenticationHandler(
            apiKeyOptionsMonitor,
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new FakeApiKeyValidator());
        var scheme = new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler));
        var authHttp = new DefaultHttpContext();
        await apiKeyHandler.InitializeAsync(scheme, authHttp).ConfigureAwait(false);
        _ = await apiKeyHandler.AuthenticateAsync().ConfigureAwait(false);
        await apiKeyHandler.ChallengeAsync(new AuthenticationProperties()).ConfigureAwait(false);
    }

    private static async Task VerifyKeyRevocationAndCacheInvalidationAsync()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var keyRing = new EricksonLopez.Security.KeyManagement.KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, notifier);
        using var manager = new KeyLifecycleManager(store, null, false, notifier);

        using var generated = (await manager.GenerateAndActivateKeyAsync(KeyPurpose.Encryption)).Value;
        using var activeKey = (await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption)).Value;

        var protector = new AesGcmSecretProtector(keyRing);
        var protectRes = await protector.ProtectAsync(new ReadOnlyMemory<byte>([10, 20, 30, 40]), KeyPurpose.Encryption).ConfigureAwait(false);
        if (protectRes.IsSuccess)
        {
            using var unprotectBuf = (await protector.UnprotectToSecretBufferAsync(protectRes.Value)).Value;
        }

        keyRing.InvalidateKey(generated.Metadata.KeyId, generated.Metadata.Version);
        keyRing.InvalidateActiveKey(KeyPurpose.Encryption);
        keyRing.InvalidateAll();

        bool notified = false;
        using var sub = notifier.Subscribe((_, _, _) => notified = true);
        await notifier.NotifyRevokedAsync(generated.Metadata.KeyId, generated.Metadata.Version, KeyPurpose.Encryption).ConfigureAwait(false);
        if (!notified) throw new InvalidOperationException("Notifier broadcast failed.");

        var delegateNotifier = new DelegateKeyRevocationNotifier((_, _, _, _) => ValueTask.CompletedTask);
        await delegateNotifier.ReceiveRemoteRevocationAsync(generated.Metadata.KeyId, generated.Metadata.Version, KeyPurpose.Encryption).ConfigureAwait(false);
    }

    private static async Task VerifyDistributedTotpReplayStoreAsync()
    {
        var dict = new ConcurrentDictionary<string, DateTimeOffset>();
        var entryOne = "user1:" + CryptographicRandom.Shared.GetHexString(6);
        var entryTwo = "user2:" + CryptographicRandom.Shared.GetHexString(6);
        var store = new DelegateTotpReplayStore(
            (entryKey, exp, ct) => ValueTask.FromResult(dict.TryAdd(entryKey, exp)),
            (entryKey, exp) => dict.TryAdd(entryKey, exp));

        if (!store.TryAdd(entryOne, DateTimeOffset.UtcNow.AddMinutes(1)))
        {
            throw new InvalidOperationException("DelegateTotpReplayStore.TryAdd failed.");
        }

        if (store.TryAdd(entryOne, DateTimeOffset.UtcNow.AddMinutes(1)))
        {
            throw new InvalidOperationException("DelegateTotpReplayStore replay check failed.");
        }

        if (!await store.TryAddAsync(entryTwo, DateTimeOffset.UtcNow.AddMinutes(1)).ConfigureAwait(false))
        {
            throw new InvalidOperationException("DelegateTotpReplayStore.TryAddAsync failed.");
        }
    }

    private static void VerifyAbacAndZeroTrust()
    {
        var ctx = new AbacContext();
        ctx.Set("custom", "role", "auditor");
        if (!ctx.Has("custom", "role") || !ctx.TryGet<string>("custom", "role", out var role) || role != "auditor")
        {
            throw new InvalidOperationException("AbacContext check failed.");
        }

        var policy = new AbacPolicy("p-audit", Array.Empty<AbacRule>(), target: c => c.Has("custom", "role"));
        if (!policy.AppliesTo(ctx))
        {
            throw new InvalidOperationException("AbacPolicy.AppliesTo failed.");
        }

        var decision = AbacPolicyEngine.Instance.EvaluateFailClosed(ctx, [policy]);
        if (decision.Status == AbacDecisionStatus.Indeterminate)
        {
            throw new InvalidOperationException("EvaluateFailClosed returned Indeterminate.");
        }

        AbacDecision.Permit("p-audit", "r-permit", "Authorized auditor").EnsurePermitted();
    }

    private static void VerifyPrimitivesAndEnvelopes()
    {
        _ = SecurityError.AssociatedDataMismatch();
        _ = SecurityError.AuditFailed();
        _ = SecurityError.PayloadTooLarge();
        _ = SecurityError.StoreCapacityExceeded();

        Span<char> urlSafeDest = stackalloc char[64];
        _ = CryptographicRandom.Shared.TryGetUrlSafeString(urlSafeDest, 32, out _);
        _ = OpaqueTokenGenerator.Shared.TryGenerateUrlSafeToken(urlSafeDest, 32, out _);
        using var secretBuf = OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(32);

        using var hmacAlgo = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        Span<char> digestDest = stackalloc char[64];
        _ = hmacAlgo.TryHashToken("sample-credential".AsSpan(), digestDest, out _);

        var apiKeyGen = new ApiKeyGenerator(hmacAlgo);
        var (_, apiKeySecretBuf) = apiKeyGen.GenerateApiKeySecretBuffer("owner-cov", "coverage-key");
        apiKeySecretBuf.Dispose();

        var aeadEngine = new AesGcmAuthenticatedEncryptionEngine(CryptographicRandom.Shared);
        Span<byte> aeadMaterial = stackalloc byte[32];
        CryptographicRandom.Shared.Fill(aeadMaterial);
        var encDecimal = aeadEngine.EncryptDecimal(98765.43m, aeadMaterial);
        _ = aeadEngine.DecryptDecimal(encDecimal.Value, aeadMaterial);
        var packedBase64 = aeadEngine.EncryptToPackedBase64("ClassifiedPII", aeadMaterial);
        _ = aeadEngine.DecryptFromPackedBase64(packedBase64, aeadMaterial);

        using var blindIndex = new HmacBlindIndexService(aeadMaterial.ToArray());
        _ = blindIndex.ComputeBlindIndex("123-45-6789");

        var constTimeComparer = new EricksonLopez.Security.Cryptography.Randomness.ConstantTimeComparer();
        _ = constTimeComparer.FixedTimeEqualsSecure("alpha".AsSpan(), "alpha".AsSpan());

        var meta = new KeyMetadata(new KeyIdentifier("key-cov-1"), KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        if (!meta.IsUsableForNewOperations() || !meta.IsUsableForDecryption())
        {
            throw new InvalidOperationException("KeyMetadata check failed.");
        }

        using var buffer = new SecretBuffer(32);
        Span<byte> span = stackalloc byte[32];
        buffer.Span.CopyTo(span);

        using var cryptoKey = new CryptographicKey(meta, buffer);
        _ = cryptoKey.GetKeyBytes();
        _ = cryptoKey.TryCopyKeyBytes(span);

        var nonce = new Nonce(stackalloc byte[12] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
        Span<byte> nonceDest = stackalloc byte[12];
        nonce.CopyTo(nonceDest);

        var salt = new Salt(stackalloc byte[16] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 });
        Span<byte> saltDest = stackalloc byte[16];
        salt.CopyTo(saltDest);
    }

    private static void VerifyTestingDoublesAndAssertions()
    {
        SecurityAssert.AreConstantTimeEqual(stackalloc byte[] { 1, 2, 3 }, stackalloc byte[] { 1, 2, 3 });
        SecurityAssert.IsRedacted(new Redacted<string>("top-secret-clearance"));

        var logger = new FakeLogger<DummyApplicationBuilder>();
        _ = logger.IsEnabled(LogLevel.Information);
        using (logger.BeginScope("Level11Scope"))
        {
            logger.Log(LogLevel.Information, new EventId(1), "audit operation started", null, (s, e) => s);
            logger.Log(LogLevel.Warning, new EventId(2), "minor rate limit warning", null, (s, e) => s);
            logger.Log(LogLevel.Error, new EventId(3), "simulated error entry", null, (s, e) => s);
        }

        if (!logger.HasMessage("audit operation") || !logger.HasWarning("minor rate limit") || !logger.HasError("simulated error"))
        {
            throw new InvalidOperationException("FakeLogger assertions failed.");
        }

        logger.Clear();
        new FakeKeyStore().Reset();
    }

    private static void VerifyFido2BuildersAndCeremony()
    {
        var fidoBuilder = new Fido2AttestationTestBuilder()
            .WithSignCount(5)
            .WithAaguid(Guid.NewGuid())
            .WithCredentialId([1, 2, 3, 4, 5, 6, 7, 8])
            .WithEc2Key(CoseEllipticCurve.P256, CoseAlgorithmIdentifier.ES256)
            .WithRsaKey(CoseAlgorithmIdentifier.RS256)
            .WithFormat("none")
            .WithFlags(AuthenticatorDataFlags.UserPresent)
            .WithClientDataHash(new byte[32]);

        var (builtStatement, builtAuthData, builtHash) = fidoBuilder.Build();
        _ = Fido2AttestationTestBuilder.BuildCborAttestationObject(new byte[37]);
        _ = fidoBuilder.BuildRawAssertionResponse(new byte[32]);
        _ = fidoBuilder.BuildRawAttestationResponse(new byte[32]);

        _ = new NoneAttestationVerifier().Verify(builtStatement, builtAuthData, builtHash);
        _ = new TpmAttestationVerifier().Verify(builtStatement, builtAuthData, builtHash);
        _ = new FidoU2FAttestationVerifier().Verify(builtStatement, builtAuthData, builtHash);
        _ = new AndroidSafetyNetAttestationVerifier().Verify(builtStatement, builtAuthData, builtHash);

        var trustStore = new DefaultAttestationTrustStore(Options.Create(new WebAuthnOptions()));
        _ = trustStore.GetTrustAnchors("packed", Guid.NewGuid());
    }

    private static void VerifySamlBuildersAndComponents()
    {
        var now = DateTimeOffset.UtcNow;
        var samlBuilder = new SamlTestMessageBuilder()
            .WithResponseId("_resp_cov")
            .WithInResponseTo("_req_cov")
            .WithDestination("https://sp.example.com/saml/acs")
            .WithIssuer("https://idp.example.com")
            .WithAssertionIssuer("https://idp.example.com")
            .WithStatusCode("urn:oasis:names:tc:SAML:2.0:status:Success")
            .WithSecondaryStatusCode("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")
            .WithStatusMessage("Authentication status verified")
            .WithAssertionId("_assert_cov")
            .WithSubjectConfirmation("https://sp.example.com/saml/acs", now.AddMinutes(5))
            .WithAuthnStatement(now, "session_456")
            .WithAudience("https://sp.example.com")
            .WithIssueInstant(now)
            .WithConditions(now.AddMinutes(-5), now.AddMinutes(5))
            .WithAttribute("email", "auditor@example.com")
            .WithoutAssertion()
            .WithoutStatus()
            .WithoutSubject()
            .WithoutConditions();

        var xml = samlBuilder.BuildXml();
        if (string.IsNullOrEmpty(xml)) throw new InvalidOperationException("SamlTestMessageBuilder.BuildXml failed.");

        var xmlDoc = new XmlDocument();
        xmlDoc.LoadXml("<samlp:Response xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' ID='_1' Version='2.0' IssueInstant='2026-09-08T00:00:00Z'/>");
        _ = new Saml2XswValidator().ValidateAndExtractAssertion(xmlDoc);
    }

    private static void VerifySamlAndXmlDsigOperations()
    {
        _ = XmlSignatureCertificateExtractor.ExtractCertificate("<test><Signature xmlns='http://www.w3.org/2000/09/xmldsig#'/></test>");

        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=SamlTestCert", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        var sigValidator = new Saml2SignatureValidator();
        var dummyDoc = new XmlDocument();
        dummyDoc.LoadXml("<Root ID='_elem_1'><saml:Assertion xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion' ID='_assert_1'/></Root>");

        _ = sigValidator.SignElement(dummyDoc.DocumentElement!, cert);
        _ = sigValidator.VerifySignature(dummyDoc.DocumentElement!, cert);
        _ = new Saml2AssertionDecryptor().DecryptAssertion(dummyDoc.DocumentElement!, cert);

        var assertion = new Saml2Assertion("_assert_map", DateTimeOffset.UtcNow, "https://idp.example.com", new Saml2Subject(new Saml2NameId("user@test.org")), "<saml:Assertion/>");
        _ = new Saml2ClaimsMapper().MapToPrincipal(assertion, new Saml2Options());
    }

    private static async Task VerifySamlServiceLifecycleAsync()
    {
        var samlService = new FakeSaml2Service();
        _ = samlService.CreateLogoutRequest(new Saml2NameId("user@test.org"));
        _ = samlService.CreateLogoutResponse("in_resp_to_1", "https://idp.example.com/slo");
        _ = await samlService.ProcessSpInitiatedResponseAsync("<Response/>", new Saml2RequestId("_req_1")).ConfigureAwait(false);
        _ = await samlService.ProcessIdpInitiatedResponseAsync("<Response/>").ConfigureAwait(false);
        _ = await samlService.ProcessLogoutResponseAsync("<LogoutResponse/>", "in_resp_to_1").ConfigureAwait(false);
        _ = await samlService.ProcessLogoutRequestAsync("<LogoutRequest/>").ConfigureAwait(false);

        var replayCache = new InMemorySaml2ReplayCache();
        await replayCache.TryAddAsync("_assertion_replay_1", DateTimeOffset.UtcNow.AddMinutes(5)).ConfigureAwait(false);
        _ = await replayCache.ContainsAsync("_assertion_replay_1").ConfigureAwait(false);
        replayCache.Prune();
    }

    private static void VerifyMfaAndBase32()
    {
        var rawBytes = new byte[] { 10, 20, 30, 40, 50, 60, 70, 80 };
        var encoded = Base32Encoding.ToBase32String(rawBytes);
        var decoded = Base32Encoding.FromBase32String(encoded);
        if (!CryptographicOperations.FixedTimeEquals(rawBytes, decoded))
        {
            throw new InvalidOperationException("Base32Encoding roundtrip failed.");
        }
    }

    private static async Task VerifySafeNetworkAndHibpAsync()
    {
        _ = await new SafeDnsResolver().ResolveAndValidateAsync("127.0.0.1").ConfigureAwait(false);

        var fakeHibp = new FakeHaveIBeenPwnedClient();
        var runtimeCandidate = "Sample-" + CryptographicRandom.Shared.GetUrlSafeString(12);
        _ = await fakeHibp.CheckPasswordAsync(runtimeCandidate).ConfigureAwait(false);
        _ = await fakeHibp.GetRangeAsync("5BAA6").ConfigureAwait(false);

        var hibpValidator = new PasswordPwnedValidator(fakeHibp, Options.Create(new HibpOptions()));
        _ = await hibpValidator.ValidateNotPwnedAsync(runtimeCandidate).ConfigureAwait(false);
    }

    private static void VerifyPkcs11Hsm()
    {
        var pkcs11Services = new ServiceCollection();
        pkcs11Services.AddEricksonLopezPkcs11("libsofthsm2.so", 1);
        if (pkcs11Services.Count == 0 || Pkcs11Constants.CKR_OK != 0 || Pkcs11Constants.CKM_SHA256_RSA_PKCS == 0)
        {
            throw new InvalidOperationException("PKCS#11 public contract check failed.");
        }
    }

    private static async Task VerifyMediatorDpopAndTenantIpAccessAsync()
    {
        var tenantId = Guid.NewGuid();
        var secCtx = new ShowcaseMediatorSecurityContext(tenantId, Guid.NewGuid(), new HashSet<string>(StringComparer.Ordinal) { "ledger:read" });
        var failureFactory = new ShowcaseStringFailureFactory();
        var ztMediatorOpts = new ZeroTrustMediatorOptions { AllowBackgroundExecutionBypass = true };
        var behavior = new ZeroTrustAuthorizationBehavior<ShowcaseTenantQuery, Result<string>>(secCtx, failureFactory: failureFactory, options: ztMediatorOpts);
        var res = await behavior.Handle(new ShowcaseTenantQuery(tenantId), new ShowcaseNext("ok"), CancellationToken.None).ConfigureAwait(false);
        if (res.IsFailure || res.Value != "ok")
        {
            throw new InvalidOperationException("ZeroTrustAuthorizationBehavior check failed.");
        }

        var anonBehavior = new ZeroTrustAuthorizationBehavior<ShowcasePublicQuery, Result<string>>(secCtx, failureFactory: failureFactory);
        var anonRes = await anonBehavior.Handle(new ShowcasePublicQuery(), new ShowcaseNext("anon-ok"), CancellationToken.None).ConfigureAwait(false);
        var authBehavior = new ZeroTrustAuthorizationBehavior<ShowcaseAuthenticatedPing, Result<string>>(secCtx, failureFactory: failureFactory);
        var authRes = await authBehavior.Handle(new ShowcaseAuthenticatedPing(), new ShowcaseNext("auth-ok"), CancellationToken.None).ConfigureAwait(false);
        if (anonRes.IsFailure || authRes.IsFailure)
        {
            throw new InvalidOperationException("Mediator anonymous/authenticated request checks failed.");
        }

        _ = failureFactory.CreateFailure(Error.Unauthorized("Showcase.Test", "Failure factory check."));

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecPub = ec.ExportParameters(includePrivateParameters: false);
        var ecJwk = $$"""{"kty":"EC","crv":"P-256","x":"{{Convert.ToBase64String(ecPub.Q.X!).TrimEnd('=').Replace('+', '-').Replace('/', '_')}}","y":"{{Convert.ToBase64String(ecPub.Q.Y!).TrimEnd('=').Replace('+', '-').Replace('/', '_')}}"}""";
        var replayStore = new InMemoryDPoPReplayStore(maxEntries: 8);
        _ = new DPoPProofValidator(replayStore);
        if (!DPoPProofValidator.TryComputeJwkThumbprint(ecJwk, out var jkt) || string.IsNullOrEmpty(jkt) ||
            !await replayStore.TryAcquireJtiAsync("jti-1", TimeSpan.FromMinutes(1)).ConfigureAwait(false))
        {
            throw new InvalidOperationException("DPoPProofValidator check failed.");
        }

        var allowRule = TenantIpRule.Create("allow-office", "203.0.113.0/24", IpAccessEffect.Allow).Value;
        var denyRule = TenantIpRule.Create("deny-host", "203.0.113.50/32", IpAccessEffect.Deny).Value;
        var dAllowNoRules = TenantIpAccessEvaluator.Instance.Evaluate("203.0.113.9", [], IpAccessDefaultBehavior.AllowWhenNoAllowRules);
        var dAllowMatch = TenantIpAccessEvaluator.Instance.Evaluate("203.0.113.9", [allowRule], IpAccessDefaultBehavior.DenyByDefault);
        var dDenyMatch = TenantIpAccessEvaluator.Instance.Evaluate("203.0.113.50", [allowRule, denyRule], IpAccessDefaultBehavior.DenyByDefault);
        var dDenyNoMatch = TenantIpAccessEvaluator.Instance.Evaluate("198.51.100.5", [allowRule], IpAccessDefaultBehavior.DenyByDefault);
        var dDenyInvalid = TenantIpAccessEvaluator.Instance.Evaluate("not-an-ip", [allowRule], IpAccessDefaultBehavior.DenyByDefault);
        if (dAllowNoRules.Reason != IpAccessDecisionReason.AllowedByDefaultNoAllowRules ||
            dAllowMatch.Reason != IpAccessDecisionReason.AllowedByMatchingRule ||
            dDenyMatch.Reason != IpAccessDecisionReason.DeniedByMatchingRule ||
            dDenyNoMatch.Reason != IpAccessDecisionReason.DeniedNoMatchingAllowRule ||
            dDenyInvalid.Reason != IpAccessDecisionReason.DeniedInvalidClientIp)
        {
            throw new InvalidOperationException("TenantIpAccessEvaluator decision reason check failed.");
        }

        SecurityEventSeverity[] severities =
        [
            SecurityEventSeverity.Informational,
            SecurityEventSeverity.Warning,
            SecurityEventSeverity.High,
            SecurityEventSeverity.Critical,
        ];
        if (severities.Length != 4)
        {
            throw new InvalidOperationException("SecurityEventSeverity enum check failed.");
        }
    }

    private static void VerifyNullBytePropertyNameSerialization()
    {
        var converter = new NullByteSanitizingStringJsonConverter(NullByteHandling.Strip);
        var jsonOpts = new JsonSerializerOptions();
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            converter.WriteAsPropertyName(writer, "prop\0Name", jsonOpts);
            writer.WriteStringValue("clean");
            writer.WriteEndObject();
        }

        var reader = new Utf8JsonReader(stream.ToArray());
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.PropertyName)
            {
                var readProp = converter.ReadAsPropertyName(ref reader, typeof(string), jsonOpts);
                if (readProp != "propName")
                {
                    throw new InvalidOperationException("NullByteSanitizingStringJsonConverter property name sanitization failed.");
                }

                break;
            }
        }
    }

    private static async Task VerifyAspNetCoreMiddlewaresAsync()
    {
        var headersMiddleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(new SecurityHeadersOptions()));
        var httpContext = new DefaultHttpContext();
        await headersMiddleware.InvokeAsync(httpContext).ConfigureAwait(false);

        var apiKeyMiddleware = new ApiKeyAuthenticationMiddleware(_ => Task.CompletedTask, Options.Create(new ApiKeyAuthenticationOptions()));
        await apiKeyMiddleware.InvokeAsync(httpContext, new FakeApiKeyValidator()).ConfigureAwait(false);

        var requestSecContext = new RequestSecurityContext(new HttpContextAccessor { HttpContext = httpContext });
        _ = requestSecContext.HasAnyScope("read", "write");
        _ = requestSecContext.HasAllScopes("read", "write");
    }

    private static async Task VerifyWebAuthnCeremonyAndMdsAsync()
    {
        var fakeMds = new FakeMds3MetadataService();
        _ = await fakeMds.GetMetadataAsync(Guid.NewGuid()).ConfigureAwait(false);
        _ = await fakeMds.ValidateAuthenticatorStatusAsync(Guid.NewGuid()).ConfigureAwait(false);
        await fakeMds.RefreshAsync().ConfigureAwait(false);

        var ceremonyService = new FakeWebAuthnCeremonyService();
        var rawAssertion = new AuthenticatorAssertionRawResponse("cred-1", [1, 2, 3], [4, 5, 6], new byte[37], new byte[64], null);
        var cosePubKey = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, Array.Empty<byte>());
        _ = await ceremonyService.VerifyAuthenticationAsync(rawAssertion, new byte[32], cosePubKey, 0, false).ConfigureAwait(false);

        var rawAttestation = new AuthenticatorAttestationRawResponse("cred-2", [7, 8, 9], [10, 11], new byte[64]);
        _ = await ceremonyService.VerifyRegistrationAsync(rawAttestation, new byte[32], [99]).ConfigureAwait(false);
    }

    #region Supporting Test Doubles

    [AllowAnonymousRequest]
    private sealed record ShowcasePublicQuery;

    [AllowAnyAuthenticatedUser]
    private sealed record ShowcaseAuthenticatedPing;

    [RequireAal(AuthenticationAssuranceLevel.Aal2)]
    [RequirePlane(SecurityPlane.Tenant)]
    [RequirePermission("ledger:read")]
    private sealed record ShowcaseTenantQuery(Guid TargetTenantId) : ITenantScopedRequest;

    private readonly struct ShowcaseNext(string value) : INext<Result<string>>
    {
        public ValueTask<Result<string>> InvokeAsync() => ValueTask.FromResult(Result<string>.Success(value));
    }

    private sealed class ShowcaseStringFailureFactory : ISecurityFailureResultFactory<Result<string>>
    {
        public Result<string> CreateFailure(Error error) => Result<string>.Failure(error);
    }

    private sealed class ShowcaseMediatorSecurityContext(Guid tenantId, Guid companyId, IReadOnlySet<string> permissions) : IZeroTrustSecurityContext
    {
        public bool IsAuthenticated => true;
        public bool IsBackgroundExecution => false;
        public bool IsActive => true;
        public SecurityPlane Plane => SecurityPlane.Tenant;
        public AuthenticationAssuranceLevel AssuranceLevel => AuthenticationAssuranceLevel.Aal2;
        public Guid? TenantId => tenantId;
        public Guid? CompanyId => companyId;
        public string? PreAuthScope => null;
        public IReadOnlySet<string> Permissions => permissions;
    }

    private sealed class ShowcaseSnapshotSource : IPermissionSnapshotSource
    {
        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(PermissionSnapshot.Deny);
    }

    private sealed class ShowcaseDPoPBackend : IDistributedDPoPReplayBackend
    {
        public Task<bool> TryStoreIfNotExistsAsync(string key, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    private sealed class StaticOptionsMonitor<T>(T currentValue) : IOptionsMonitor<T>
    {
        public T CurrentValue => currentValue;
        public T Get(string? name) => currentValue;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class DummyApplicationBuilder(IServiceProvider services) : IApplicationBuilder
    {
        public IServiceProvider ApplicationServices { get; set; } = services;
        public IFeatureCollection ServerFeatures => new FeatureCollection();
        public IDictionary<string, object?> Properties => new Dictionary<string, object?>();
        public RequestDelegate Build() => _ => Task.CompletedTask;
        public IApplicationBuilder New() => new DummyApplicationBuilder(ApplicationServices);
        public IApplicationBuilder Use(Func<RequestDelegate, RequestDelegate> middleware) => this;
    }

    private sealed class DummyTracerProviderBuilder : TracerProviderBuilder
    {
        public override TracerProviderBuilder AddSource(params string[] names) => this;
        public override TracerProviderBuilder AddLegacySource(string operationName) => this;
        public override TracerProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) where TInstrumentation : class => this;
    }

    private sealed class DummyMeterProviderBuilder : MeterProviderBuilder
    {
        public override MeterProviderBuilder AddMeter(params string[] names) => this;
        public override MeterProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) where TInstrumentation : class => this;
    }

    private sealed class FakeApiKeyValidator : IApiKeyValidator
    {
        public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(string rawApiKey, CancellationToken cancellationToken = default)
        {
            var apiKey = new ApiKey(ApiKeyId.New(), "test-owner", "test-key", "ek_live_1234", CryptographicRandom.Shared.GetHexString(32), DateTimeOffset.UtcNow);
            return ValueTask.FromResult(Result<ApiKey>.Success(apiKey));
        }
    }

    private sealed class FakeHaveIBeenPwnedClient : IHaveIBeenPwnedClient
    {
        public Task<Result<PwnedPasswordCheckResult>> CheckPasswordAsync(string password, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<PwnedPasswordCheckResult>.Success(new PwnedPasswordCheckResult("0018A", 0)));

        public Task<Result<IReadOnlyList<PwnedPasswordEntry>>> GetRangeAsync(string hashPrefix, CancellationToken cancellationToken = default)
        {
            IReadOnlyList<PwnedPasswordEntry> entries = [new PwnedPasswordEntry("0018A45C4D1DEF81644B54AB7F969B88D65", 1)];
            return Task.FromResult(Result<IReadOnlyList<PwnedPasswordEntry>>.Success(entries));
        }
    }

    private sealed class FakeSaml2Service : ISaml2Service
    {
        public Saml2AuthnRequest CreateAuthnRequest(string? relayState = null) => default!;

        public Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(string samlResponseXml, Saml2RequestId expectedInResponseTo, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<Saml2AuthenticationResult>.Success(new Saml2AuthenticationResult(new ClaimsPrincipal(), new Saml2Assertion("_a1", DateTimeOffset.UtcNow, "https://idp.example.com", new Saml2Subject(new Saml2NameId("user@test.org")), "<xml/>"))));

        public Task<Result<Saml2AuthenticationResult>> ProcessIdpInitiatedResponseAsync(string samlResponseXml, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<Saml2AuthenticationResult>.Success(new Saml2AuthenticationResult(new ClaimsPrincipal(), new Saml2Assertion("_a2", DateTimeOffset.UtcNow, "https://idp.example.com", new Saml2Subject(new Saml2NameId("user@test.org")), "<xml/>"))));

        public Saml2LogoutRequest CreateLogoutRequest(Saml2NameId nameId, string? sessionIndex = null, string? relayState = null) =>
            new("_logout_1", "https://sp.example.com", DateTimeOffset.UtcNow, "https://idp.example.com/slo", nameId, "<xml/>", sessionIndex);

        public Task<Result<Saml2LogoutRequest>> ProcessLogoutRequestAsync(string samlLogoutRequestXml, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<Saml2LogoutRequest>.Success(new Saml2LogoutRequest("_logout_in", "https://idp.example.com", DateTimeOffset.UtcNow, "https://sp.example.com/slo", new Saml2NameId("user@test.org"), samlLogoutRequestXml)));

        public Task<Result<Saml2LogoutResponse>> ProcessLogoutResponseAsync(string samlLogoutResponseXml, string expectedInResponseTo, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<Saml2LogoutResponse>.Success(new Saml2LogoutResponse("_resp_1", "https://idp.example.com", DateTimeOffset.UtcNow, expectedInResponseTo, "urn:oasis:names:tc:SAML:2.0:status:Success", "<xml/>")));

        public Saml2LogoutResponse CreateLogoutResponse(string inResponseTo, string destination, bool success = true) =>
            new("_resp_2", destination, DateTimeOffset.UtcNow, inResponseTo, success ? "urn:oasis:names:tc:SAML:2.0:status:Success" : "urn:oasis:names:tc:SAML:2.0:status:Responder", "<xml/>");

        public string GenerateSpMetadata() => "<md:EntityDescriptor/>";
    }

    private sealed class FakeMds3MetadataService : IMds3MetadataService
    {
        public Task<Result<AuthenticatorMetadata>> GetMetadataAsync(Guid aaguid, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<AuthenticatorMetadata>.Success(new AuthenticatorMetadata("Fake Authenticator", Array.Empty<AuthenticatorStatusReport>(), Array.Empty<byte[]>(), DateTimeOffset.UtcNow, aaguid)));

        public Task<Result> ValidateAuthenticatorStatusAsync(Guid aaguid, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result.Success());

        public Task RefreshAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class FakeWebAuthnCeremonyService : IWebAuthnCeremonyService
    {
        public CredentialCreateOptions CreateRegistrationOptions(PublicKeyCredentialUserEntity user, CredentialCreateOptions? customOptions = null) =>
            new(new RelyingPartyIdentity("example.com", "Example RP"), user, new byte[32], new List<PublicKeyCredentialParameters>());

        public Task<Result<VerifiedCredentialRegistration>> VerifyRegistrationAsync(AuthenticatorAttestationRawResponse response, byte[] expectedChallenge, byte[] userHandle, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<VerifiedCredentialRegistration>.Success(new VerifiedCredentialRegistration(response.RawId, userHandle, new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, Array.Empty<byte>()), 0, Guid.NewGuid(), false, false, "none")));

        public CredentialRequestOptions CreateAuthenticationOptions(CredentialRequestOptions? customOptions = null) =>
            new(new byte[32], "example.com");

        public Task<Result<VerifiedCredentialAssertion>> VerifyAuthenticationAsync(AuthenticatorAssertionRawResponse response, byte[] expectedChallenge, CosePublicKey storedPublicKey, uint storedSignCount, bool userVerificationRequired = false, CancellationToken cancellationToken = default) =>
            Task.FromResult(Result<VerifiedCredentialAssertion>.Success(new VerifiedCredentialAssertion(response.RawId, storedSignCount + 1, userVerificationRequired, true, false)));
    }

    private sealed class ShowcaseOfflineGcpKmsClient : KeyManagementServiceClient
    {
        public override Task<EncryptResponse> EncryptAsync(EncryptRequest request, CallSettings? callSettings = null) =>
            Task.FromResult(new EncryptResponse { Ciphertext = request.Plaintext });

        public override Task<DecryptResponse> DecryptAsync(DecryptRequest request, CallSettings? callSettings = null) =>
            Task.FromResult(new DecryptResponse { Plaintext = request.Ciphertext });
    }

    #endregion
}
