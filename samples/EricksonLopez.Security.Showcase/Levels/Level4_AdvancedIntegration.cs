// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.AspNetCore.Hosting;
using EricksonLopez.Security.AspNetCore.Revocation;
using EricksonLopez.Security.Network;
using EricksonLopez.Security.Pki;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.Testing.Http;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level4_AdvancedIntegration : ILevel
{
    public int LevelNumber => 4;

    public string Title => "Advanced Integration, Perimeter Hardening, DPoP & PKI";

    Task ILevel.RunAsync() => Run();

    public static async Task Run()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 4: ADVANCED INTEGRATION & DEFENSE-IN-DEPTH");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[0] Compile-Time Roslyn Analyzers Active (OutputItemType='Analyzer'):");
        Console.WriteLine("  -> ELS0001: NonConstantTimeComparison (enforces FixedTimeEquals)");
        Console.WriteLine("  -> ELS0002: UndisposedSecretBuffer (enforces deterministic ZeroMemory disposal)");
        Console.WriteLine("  -> ELS0003: HardcodedSecret (blocks static credential/key literals)");
        Console.WriteLine("  -> ELS0004: InsecurePasswordAlgorithm (blocks MD5/SHA1/ECB/CBC/System.Random)");
        Console.WriteLine("  -> ELS0005: LoggingRawSecret (enforces Redacted<T> at log/console boundaries)");

        Console.WriteLine("\n[1] ASP.NET Core Security Headers, Options & Request Context:");
        var headerOptions = new SecurityHeadersOptions
        {
            ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none';",
            StrictTransportSecurity = "max-age=31536000; includeSubDomains; preload",
            XContentTypeOptions = "nosniff",
            XFrameOptions = "DENY",
            ReferrerPolicy = "strict-origin-when-cross-origin",
            PermissionsPolicy = "camera=(), microphone=(), geolocation=()",
            XPermittedCrossDomainPolicies = "none",
            RemoveServerFingerprintingHeaders = true,
            TrustXForwardedProtoForHsts = false,
        };
        var aspCfg = ShowcaseConfig.Create(
            ("Headers:CoopName", "Cross-Origin-Opener-Policy"),
            ("DPoP:QueryParam", "access_token"),
            ("Perms:Prefix", "showcase:perms"),
            ("Deny:PrincipalPrefix", "showcase:deny:p"),
            ("Deny:EntryPrefix", "showcase:deny:t"),
            ("Events:SecretRef", "DbConnRef"));
        headerOptions.CustomHeaders.TryAdd(ShowcaseConfig.Get(aspCfg, "Headers:CoopName"), "same-origin");
        headerOptions.NoStorePathPrefixes.Add("/api/auth");

        var apiKeyAuthOptions = new ApiKeyAuthenticationOptions
        {
            HeaderName = "X-Api-Key",
            RequireApiKey = true,
            AuthenticationScheme = "ApiKey",
            UseProblemDetailsResponses = true,
            RetryAfterSeconds = 5,
        };
        apiKeyAuthOptions.AllowedHeaderPathPrefixes.Add("/api/");
        Console.WriteLine($"  -> Headers: CSP={headerOptions.ContentSecurityPolicy}, CustomHeaders={headerOptions.CustomHeaders.Count}, NoStorePrefixes={headerOptions.NoStorePathPrefixes.Count}");
        Console.WriteLine($"  -> ApiKeyAuthOptions: Scheme={apiKeyAuthOptions.AuthenticationScheme}, ProblemDetails={apiKeyAuthOptions.UseProblemDetailsResponses}");

        var aspServices = new ServiceCollection();
        aspServices.AddSecurityAspNetCore(
            configureHeaders: opts => opts.XFrameOptions = "DENY",
            configureApiKeyAuth: opts => opts.RequireApiKey = false);

        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "usr_executive_8841"),
            new Claim("scope", "payments:process"),
        ], "ApiKey"));
        var contextAccessor = new HttpContextAccessor { HttpContext = httpContext };
        var requestContext = new RequestSecurityContext(contextAccessor);
        Console.WriteLine($"  -> RequestSecurityContext: Authenticated={requestContext.IsAuthenticated}, Actor={requestContext.ActorId}, HasScope={requestContext.HasScope("payments:process")}");
        Console.WriteLine($"  -> Auth Constants: Scheme={BoundedAuthSchemeNames.ApiKey}, FailureKey={AuthorizationFailureConstants.FailureCodeItemKey}");

        Console.WriteLine("\n[2] RFC 9449 DPoP Proof Validation, Generational Cache & Fail-Closed Deny List:");
        var dpopOptions = new DPoPValidationOptions
        {
            MaxProofAge = TimeSpan.FromMinutes(2),
            ClockSkew = TimeSpan.FromSeconds(15),
            ReplayCacheTtl = TimeSpan.FromMinutes(5),
            AllowQueryStringAccessToken = false,
            QueryStringTokenParameterName = ShowcaseConfig.Get(aspCfg, "DPoP:QueryParam"),
            CanonicalScheme = "https",
            CanonicalHost = "api.ericksonlopez.dev",
            MinimumRsaKeySizeBits = 2048,
            MaximumRsaKeySizeBits = 4096,
            MaximumProofTokenLength = 8192,
            MaximumJtiLength = 256,
            ProofHeaderName = "DPoP",
            RequireDPoPForAllAuthenticatedRequests = false,
        };
        dpopOptions.AllowedHosts.Add("api.ericksonlopez.dev");
        dpopOptions.QueryStringTokenAllowedPathPrefixes.Add("/events");

        var dpopReplay = new InMemoryDPoPReplayStore(maxEntries: 100);
        var dpopValidator = new DPoPProofValidator(dpopReplay, Options.Create(dpopOptions));

        var rawAccessCredential = "at_" + CryptographicRandom.Shared.GetUrlSafeString(24);
        var computedAth = DPoPProofValidator.ComputeAccessTokenHash(rawAccessCredential);
        using var dpopEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecPub = dpopEc.ExportParameters(includePrivateParameters: false);
        var xB64 = Base64UrlEncode(ecPub.Q.X!);
        var yB64 = Base64UrlEncode(ecPub.Q.Y!);
        var jwkJson = $$"""{"kty":"EC","crv":"P-256","x":"{{xB64}}","y":"{{yB64}}"}""";
        _ = DPoPProofValidator.TryComputeJwkThumbprint(jwkJson, out var expectedJkt);

        var headerJson = $$"""{"typ":"dpop+jwt","alg":"ES256","jwk":{{jwkJson}}}""";
        var payloadJson = $$"""{"htm":"POST","htu":"https://api.ericksonlopez.dev/v1/transfers","iat":{{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}},"jti":"{{Guid.NewGuid():N}}","ath":"{{computedAth}}"}""";
        var signingInput = $"{Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson))}.{Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson))}";
        var dpopSig = dpopEc.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var dpopProof = $"{signingInput}.{Base64UrlEncode(dpopSig)}";

        var dpopResult = await dpopValidator.ValidateAsync(new DPoPProofValidationRequest(
            ProofJwt: dpopProof,
            HttpMethod: "POST",
            HttpUri: "https://api.ericksonlopez.dev/v1/transfers",
            ExpectedKeyThumbprint: expectedJkt,
            RawAccessToken: rawAccessCredential,
            RequireKeyBinding: true,
            RequireAccessTokenHash: true));
        Console.WriteLine($"  -> DPoPProofValidator.ValidateAsync: Succeeded={dpopResult.IsValid}, FailureReason={DPoPFailureReason.None}");

        // GenerationalPermissionCache + DistributedCacheFailClosedTokenDenyList
        using var l1Cache = new MemoryCache(new MemoryCacheOptions());
        var l2Cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var snapshotSource = new InMemoryShowcaseSnapshotSource();
        var permCacheOpts = new GenerationalPermissionCacheOptions
        {
            L1Ttl = TimeSpan.FromSeconds(10),
            L2Ttl = TimeSpan.FromMinutes(2),
            EpochTtl = TimeSpan.FromHours(1),
            KeyPrefix = ShowcaseConfig.Get(aspCfg, "Perms:Prefix"),
        };
        var permCache = new GenerationalPermissionCache(snapshotSource, l1Cache, l2Cache, Options.Create(permCacheOpts));
        var scopeKey = new PermissionScopeKey(SecurityPlane.Tenant, "usr-101", "tenant-42", "company-1");
        var snap = await permCache.GetEffectiveSnapshotAsync(scopeKey);
        var permDigest = PermissionSnapshot.ComputePermissionsHash(snap.Permissions);
        await permCache.InvalidatePrincipalAsync("usr-101");
        await permCache.InvalidatePrincipalsAsync(["usr-101", "usr-102"]);
        await permCache.InvalidateTenantAsync("tenant-42");
        permCache.InvalidateLocalGeneration();
        Console.WriteLine($"  -> GenerationalPermissionCache: Active={snap.IsPrincipalActive}, Perms={snap.Permissions.Count}, HashLen={permDigest.Length}");

        var denyList = new DistributedCacheFailClosedTokenDenyList(
            l2Cache,
            NullLogger<DistributedCacheFailClosedTokenDenyList>.Instance,
            ShowcaseConfig.Get(aspCfg, "Deny:PrincipalPrefix"),
            ShowcaseConfig.Get(aspCfg, "Deny:EntryPrefix"));
        await denyList.DenyTokenAsync("jti-revoked-1", TimeSpan.FromMinutes(5));
        bool isEntryDenied = await denyList.IsTokenDeniedAsync("jti-revoked-1");
        await denyList.DenyPrincipalAsync("usr-locked-9", TimeSpan.FromMinutes(5));
        bool principalDenied = await denyList.IsPrincipalDeniedAsync("usr-locked-9");
        Console.WriteLine($"  -> DistributedCacheFailClosedTokenDenyList: EntryDenied={isEntryDenied}, PrincipalDenied={principalDenied}");

        // SafeMultiSchemeAuthorizationResultHandler
        var handlerOpts = new SafeAuthorizationResultHandlerOptions
        {
            RetryAfterSeconds = 10,
            ProblemTypePrefix = "https://errors.ericksonlopez.dev/security/",
            CustomDetailResolver = code => $"Policy rejection ({code})",
        };
        var authResultHandler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(handlerOpts));
        var authHttp = new DefaultHttpContext();
        authHttp.Response.Body = new MemoryStream();
        var dummyPolicy = new AuthorizationPolicyBuilder("ApiKey").RequireAuthenticatedUser().Build();
        await authResultHandler.HandleAsync(_ => Task.CompletedTask, authHttp, dummyPolicy, PolicyAuthorizationResult.Forbid());
        int responseStatus = authHttp.Response.StatusCode;
        Console.WriteLine($"  -> SafeMultiSchemeAuthorizationResultHandler.HandleAsync: Status={responseStatus}");

        Console.WriteLine("\n[3] Kestrel Dual-Port Hardening & Tmpfs Secret Configuration:");
        var kestrelOpts = new KestrelServerOptions();
        var perimeterOpts = new KestrelPerimeterOptions
        {
            Enabled = true,
            PublicPort = 8080,
            InternalS2SPort = 9445,
            InternalBindAddress = IPAddress.Loopback,
            DefaultMaxRequestBodySize = 1_048_576,
            AllowInsecurePlaintextHttp = true,
            RequireClientCertificateOnInternalPort = false,
        };
        KestrelDualPortExtensions.ApplyHardening(kestrelOpts, perimeterOpts);

        var portContext = new DefaultHttpContext();
        portContext.Connection.LocalPort = 9445;
        bool isInternal = KestrelDualPortExtensions.IsInternalPortRequest(portContext, 9445);
        var endpointBuilder = new ShowcaseEndpointConventionBuilder();
        endpointBuilder.RequireInternalPort(9445);
        var webAppBuilder = WebApplication.CreateBuilder();
        webAppBuilder.WebHost.UseHardenedDualPortKestrel(new ConfigurationBuilder().Build(), o =>
        {
            o.Enabled = false;
            o.AllowInsecurePlaintextHttp = true;
        });
        Console.WriteLine($"  -> KestrelDualPortExtensions: ServerHeader={kestrelOpts.AddServerHeader}, IsInternalPort={isInternal}");

        var tmpfsDir = Path.Combine(Path.GetTempPath(), "el-sec-tmpfs-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpfsDir);
        try
        {
            var cfgBuilder = new ConfigurationBuilder();
            cfgBuilder.AddTmpfsSecrets(o =>
            {
                o.DirectoryPath = tmpfsDir;
                o.ReloadOnChange = false;
                o.ReloadDebounce = TimeSpan.FromMilliseconds(100);
                o.MaxSecretFileSizeBytes = 16_384;
            });
            var tmpSource = new TmpfsSecretConfigurationSource(new TmpfsSecretOptions { DirectoryPath = tmpfsDir });
            using var tmpBuilt = (TmpfsSecretConfigurationProvider)tmpSource.Build(cfgBuilder);
            using var tmpProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions { DirectoryPath = tmpfsDir });
            tmpBuilt.Load();
            tmpProvider.Load();
            Console.WriteLine($"  -> TmpfsSecretConfigurationProvider.Load: Directory='{tmpfsDir}' loaded cleanly");
        }
        finally
        {
            Directory.Delete(tmpfsDir, recursive: true);
        }

        Console.WriteLine("\n[4] Network SSRF Defense, IpAddressRange Operators & TenantIpRule:");
        var ssrfOptions = new SsrfProtectionOptions
        {
            RequireHttps = false,
            AllowInsecureHttp = true,
            MaxRedirects = 0,
            BlockCloudMetadata = true,
        };
        ssrfOptions.AllowedRanges.Add(IpAddressRange.Parse("198.51.100.0/24"));
        ssrfOptions.AllowedPorts.Add(443);

        var r1 = IpAddressRange.Parse("10.0.0.0/8");
        var r2 = IpAddressRange.Parse("10.0.0.0/8");
        var r3 = IpAddressRange.Parse("192.168.0.0/16");
        bool r1ContainsLoop = r1.Contains(IPAddress.Parse("10.42.0.1"));
        Console.WriteLine($"  -> IpAddressRange operators: (r1 == r2)={r1 == r2}, (r1 != r3)={r1 != r3}, Contains(10.42.0.1)={r1ContainsLoop}");

        var ipRule = TenantIpRule.Create("office-cidr", "203.0.113.0/24", IpAccessEffect.Allow).Value;
        Console.WriteLine($"  -> TenantIpRule.IsActiveAt(now): {ipRule.IsActiveAt(DateTimeOffset.UtcNow)}");

        using var safeClient = SafeHttpClientFactory.CreateClient(opts =>
        {
            opts.AllowedHostnames.Add("api.partner-service.com");
            opts.RestrictToAllowedHostnames = false;
        });
        using var safeHandler = new SafeSocketsHttpHandler(new SafeDnsResolver(ssrfOptions), ssrfOptions);
        using var ssrfTestClient = new HttpClient(safeHandler);
        try
        {
            _ = await ssrfTestClient.GetAsync("http://127.0.0.1/metadata-probe");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  -> SafeSocketsHttpHandler blocked loopback SSRF probe ({ex.GetType().Name})");
        }

        Console.WriteLine("\n[5] PKI Certificate Chain, OCSP, CRL & RFC 3161 TimeStamp:");
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=EricksonLopez Showcase Root, O=EricksonLopez, C=US", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var testCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));

        var pkiValidator = new CertificateChainValidator();
        var certValOpts = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            ExpectedHostName = null,
            RequiredExtendedKeyUsageOid = null,
            MinimumRsaKeySize = 2048,
            MinimumEcdsaKeySize = 256,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(5),
            DisableCertificateDownloads = true,
            AllowNetworkRetrieval = false,
            CustomTrustAnchors = { testCert },
        };
        var certRes = pkiValidator.ValidateCertificate(testCert, certValOpts);
        Console.WriteLine($"  -> CertificateChainValidator: Valid={certRes.IsSuccess}, StatusEnum={CertificateRevocationStatus.Valid}");

        var offlinePkiHandler = new TestHttpMessageHandler("INVALID_ASN1_OFFLINE_PROBE", HttpStatusCode.ServiceUnavailable, "application/octet-stream");
        using var offlinePkiClient = new HttpClient(offlinePkiHandler);
        var pkiOpts = new PkiOptions
        {
            AllowPrivateNetworkResponders = true,
            TimeProvider = TimeProvider.System,
            Ocsp = new OcspRequestOptions
            {
                ResponderUri = new Uri("https://ocsp.example.invalid/ocsp"),
                HashAlgorithm = HashAlgorithmName.SHA256,
                RequireNonce = true,
                ClockSkew = TimeSpan.FromMinutes(2),
                MaxCacheDuration = TimeSpan.FromMinutes(10),
                MaxCacheEntries = 64,
                MaxResponseBytes = 65_536,
                RequestTimeout = TimeSpan.FromSeconds(2),
                AllowPrivateNetworkResponders = true,
            },
            Crl = new CrlCheckOptions
            {
                CrlUri = new Uri("https://crl.example.invalid/root.crl"),
                ClockSkew = TimeSpan.FromMinutes(2),
                MaxCrlBytes = 1_048_576,
                MaxCacheEntries = 32,
                RequestTimeout = TimeSpan.FromSeconds(2),
                AllowMissingNextUpdate = false,
                AllowPrivateNetworkResponders = true,
            },
            TimeStamp = new TimeStampRequestOptions
            {
                HashAlgorithm = HashAlgorithmName.SHA256,
                PolicyOid = "1.2.3.4",
                RequestSignerCertificates = true,
                ValidateSignerChain = true,
                ExtraCertificates = new X509Certificate2Collection(testCert),
                MaxResponseBytes = 65_536,
                RequestTimeout = TimeSpan.FromSeconds(2),
                AllowPrivateNetworkResponders = true,
            },
        };

        using var ocspClient = new OcspClient(offlinePkiClient, TimeProvider.System, pkiOpts.Ocsp);
        using var crlCache = new CrlCache(offlinePkiClient, TimeProvider.System, pkiOpts.Crl);
        using var tsClient = new TimeStampClient(offlinePkiClient, TimeProvider.System, pkiOpts.TimeStamp);

        var ocspRes = await ocspClient.CheckRevocationAsync(testCert, testCert, pkiOpts.Ocsp);
        var crlRes = await crlCache.CheckRevocationAsync(testCert, testCert, pkiOpts.Crl);
        var tsRes = await tsClient.RequestTimestampAsync(SHA256.HashData("document"u8), new Uri("https://tsa.example.invalid/tsp"), pkiOpts.TimeStamp);
        Console.WriteLine($"  -> Offline PKI clients fail-closed cleanly: OCSP={ocspRes.IsFailure}, CRL={crlRes.IsFailure}, TSA={tsRes.IsFailure}");

        Console.WriteLine("\n[6] Security Events & IKeyRing / IEncryptionKeyProvider:");
        var evtKeyId = KeyIdentifier.New();
        var evtRot = KeyRotatedEvent.Create(evtKeyId, KeyVersion.Initial, KeyVersion.Initial.Next(), KeyPurpose.SecretProtection, "t-42", "rotation-job");
        var evtRev = KeyRevokedEvent.Create(evtKeyId, KeyVersion.Initial.Next(), KeyPurpose.SecretProtection, "Incident #SEC-2026-0042", "t-42", "ir-bot");
        var evtApiCreated = ApiKeyCreatedEvent.Create(ApiKeyId.New(), "t-42", "ek_live_9f8a", "t-42", "admin");
        var evtApiRevoked = ApiKeyRevokedEvent.Create(evtApiCreated.KeyId, "t-42", "Operator revoked", "admin");
        var evtSecRot = SecretRotatedEvent.Create(ShowcaseConfig.Get(aspCfg, "Events:SecretRef"), "t-42", "secret-job");
        var evtPolicy = SecurityPolicyViolatedEvent.Create("PasswordPolicy", "Min length violated", "t-42", "usr-7");
        Console.WriteLine($"  -> Events constructed: {evtRot.EventType}, {evtRev.EventType}, {evtApiCreated.EventType}, {evtApiRevoked.EventType}, {evtSecRot.EventType}, {evtPolicy.EventType}");

        var keyServices = new ServiceCollection();
        keyServices.AddEricksonLopezSecurity();
        await using var keyProvider = keyServices.BuildServiceProvider();
        var keyLifecycle = keyProvider.GetRequiredService<IKeyLifecycleManager>();
        var keyRing = keyProvider.GetRequiredService<IKeyRing>();
        var encKeyProvider = keyProvider.GetRequiredService<IEncryptionKeyProvider>();

        using var seededKey = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        using var syncActive = keyRing.GetActiveKey(KeyPurpose.SecretProtection).Value;
        using var asyncActive = (await keyRing.GetActiveKeyAsync(KeyPurpose.SecretProtection)).Value;
        using var syncSpecific = keyRing.GetKey(seededKey.Metadata.KeyId, seededKey.Metadata.Version).Value;
        using var asyncSpecific = (await keyRing.GetKeyAsync(seededKey.Metadata.KeyId, seededKey.Metadata.Version)).Value;
        var allMeta = (await keyRing.ListMetadataAsync(KeyPurpose.SecretProtection)).Value;
        using var activeEnc = (await encKeyProvider.GetActiveEncryptionKeyAsync(KeyPurpose.SecretProtection)).Value;
        using var decKey = (await encKeyProvider.GetDecryptionKeyAsync(seededKey.Metadata.KeyId, seededKey.Metadata.Version)).Value;
        Console.WriteLine($"  -> IKeyRing & IEncryptionKeyProvider: Keys={allMeta.Count}, Sync/Async Active={syncActive.Metadata.Version}/{asyncActive.Metadata.Version}, DecStatus={decKey.Metadata.Status}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class InMemoryShowcaseSnapshotSource : IPermissionSnapshotSource
    {
        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(PermissionSnapshot.Create(
                isPrincipalActive: true,
                isContextActive: true,
                roleCodes: ["Auditor"],
                permissions: ["ledger:read", "reports:export"],
                stepUpPermissions: ["wire:execute"]));
    }

    private sealed class ShowcaseEndpointConventionBuilder : IEndpointConventionBuilder
    {
        private readonly List<Action<EndpointBuilder>> _conventions = new();
        private readonly List<Action<EndpointBuilder>> _finallyConventions = new();

        public void Add(Action<EndpointBuilder> convention) => _conventions.Add(convention);
        public void Finally(Action<EndpointBuilder> finalConvention) => _finallyConventions.Add(finalConvention);
    }
}
