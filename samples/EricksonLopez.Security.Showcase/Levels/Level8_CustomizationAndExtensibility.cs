// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Identity;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.Testing.Fakes;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.Testing.Logging;
using EricksonLopez.Security.Tokens;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level8_CustomizationAndExtensibility : ILevel
{
    public int LevelNumber => 8;

    public string Title => "Custom Extensibility, Seam Replacement & Testing Doubles";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 8: CUSTOMIZATION, EXTENSIBILITY & COMPONENT REPLACEMENT");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[1] Registering Custom IKeyStore Decorator & Extensibility Seams:");

        var services = new ServiceCollection();
        services.AddEricksonLopezSecurity();
        services.AddSingleton<IKeyStore>(_ => new CustomAuditedKeyStore(new InMemoryKeyStore()));
        services.AddSingleton<IKmsKeyWrappingProvider, CustomAuditedKmsWrappingProvider>();
        services.AddSingleton<IMakerCheckerReplayStore, CustomMakerCheckerReplayStore>();
        services.AddSingleton<IDistributedDPoPReplayBackend, CustomDPoPReplayBackend>();
        services.AddSingleton<ITokenRevocationStore, CustomInMemoryTokenRevocationStore>();
        services.AddSingleton<IDigitalSignatureEngine, CustomHmacSignatureEngine>();

        await using var provider = services.BuildServiceProvider();
        var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
        using var generatedKey = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        Console.WriteLine($"  -> CustomAuditedKeyStore persisted key: {new Redacted<string>(generatedKey.Metadata.KeyId.Value)}");

        // Exercise custom IKmsKeyWrappingProvider seam
        var kmsSeam = provider.GetRequiredService<IKmsKeyWrappingProvider>();
        var ephemeralKey = RandomNumberGenerator.GetBytes(32);
        var wrapped = (await kmsSeam.WrapKeyAsync(ephemeralKey, "custom-aad"u8.ToArray())).Value;
        using var unwrapped = (await kmsSeam.UnwrapKeyAsync(wrapped, "custom-aad"u8.ToArray())).Value;
        Console.WriteLine($"  -> CustomAuditedKmsWrappingProvider round-trip: {unwrapped.Length} bytes");

        // Exercise custom ITokenRevocationStore seam
        var revStore = provider.GetRequiredService<ITokenRevocationStore>();
        await revStore.RevokeTokenAsync("jti-custom-1", DateTimeOffset.UtcNow.AddMinutes(5));
        bool revTok = (await revStore.IsTokenRevokedAsync("jti-custom-1")).Value;
        await revStore.RevokePrincipalAsync("usr-custom-1", DateTimeOffset.UtcNow.AddMinutes(5));
        bool revPrin = (await revStore.IsPrincipalRevokedAsync("usr-custom-1")).Value;
        int purged = (await revStore.PurgeExpiredAsync()).Value;
        Console.WriteLine($"  -> CustomInMemoryTokenRevocationStore: TokenRevoked={revTok}, PrincipalRevoked={revPrin}, Purged={purged}");

        // Exercise custom IDigitalSignatureEngine seam
        var sigEngine = provider.GetRequiredService<IDigitalSignatureEngine>();
        Span<byte> sigBuf = stackalloc byte[32];
        var signRes = sigEngine.Sign("payload-to-sign"u8, KeyIdentifier.New(), sigBuf, out int sigWritten);
        var verRes = sigEngine.Verify("payload-to-sign"u8, sigBuf[..sigWritten], KeyIdentifier.New());
        Console.WriteLine($"  -> CustomHmacSignatureEngine: Sign={signRes.IsSuccess} ({sigWritten}b), Verify={verRes.IsSuccess}");

        // Exercise custom IDistributedDPoPReplayBackend & IMakerCheckerReplayStore seams
        var dpopEntryId = "jti-custom-dpop-" + CryptographicRandom.Shared.GetHexString(4);
        var dpopBackend = provider.GetRequiredService<IDistributedDPoPReplayBackend>();
        bool dpopAcquired = await dpopBackend.TryStoreIfNotExistsAsync(dpopEntryId, TimeSpan.FromMinutes(1));
        var mcReplay = provider.GetRequiredService<IMakerCheckerReplayStore>();
        bool mcConsumed = mcReplay.TryConsumeGrant("grant-custom-1", DateTimeOffset.UtcNow.AddMinutes(1));
        Console.WriteLine($"  -> Custom Replay Seams: DPoPBackend={dpopAcquired}, McReplay={mcConsumed}");

        Console.WriteLine("\n[2] Designing Custom ABAC Dynamic Access Rules:");

        var wireTransferRule = AbacRule.PermitIf(
            ruleId: "RULE_FINANCIAL_WIRE_TRANSFER",
            condition: ctx =>
            {
                var role = ctx.Get<string>(AbacAttributeCategory.Subject, "Role");
                var mfa = ctx.Get<bool>(AbacAttributeCategory.Subject, "MfaVerified");
                var amount = ctx.Get<decimal>(AbacAttributeCategory.Resource, "TransferAmount");
                return role == "CFO" && mfa && amount < 1_000_000m;
            },
            description: "Permits wire transfers under $1M for MFA-verified CFO users.");

        var customPolicy = new AbacPolicy(
            policyId: "POLICY_FINANCIAL_OPERATIONS",
            rules: [wireTransferRule],
            combiningAlgorithm: AbacCombiningAlgorithm.DenyOverrides,
            description: "Enterprise Financial Operations Policy");

        IAbacPolicyEngine engineAsInterface = new AbacPolicyEngine();
        var validContext = new AbacContext()
            .WithSubject("Role", "CFO")
            .WithSubject("MfaVerified", true)
            .WithResource("TransferAmount", 250_000m)
            .WithAction("TransferFunds");

        var interfaceDecision = engineAsInterface.Evaluate(validContext, [customPolicy]);
        Console.WriteLine($"  -> IAbacPolicyEngine.Evaluate(): {interfaceDecision.Status} (Permitted: {interfaceDecision.IsPermitted})");
        Console.WriteLine($"  -> AbacDecisionStatus: {AbacDecisionStatus.Permit}, {AbacDecisionStatus.Deny}, {AbacDecisionStatus.NotApplicable}, {AbacDecisionStatus.Indeterminate}");
        Console.WriteLine($"  -> AbacEffect: {AbacEffect.Permit}, {AbacEffect.Deny}");

        await DemonstratePasswordHasherAndSecretsAsync();

        Console.WriteLine("\n[8] ASP.NET Core Identity Bridge — IdentityPasswordHasherBridge<TUser>:");
        var compositeBridge = new CompositePasswordHasher();
        var identityBridge = new IdentityPasswordHasherBridge<object>(compositeBridge);

        var bridgeCandidate = "Bridge!" + CryptographicRandom.Shared.GetUrlSafeString(14);
        var mismatchedInput = "Wrong!" + CryptographicRandom.Shared.GetUrlSafeString(10);
        var bridgeDigest = identityBridge.HashPassword(new object(), bridgeCandidate);
        var bridgeVerifyOk = identityBridge.VerifyHashedPassword(new object(), bridgeDigest, bridgeCandidate);
        var bridgeWrong = identityBridge.VerifyHashedPassword(new object(), bridgeDigest, mismatchedInput);
        Console.WriteLine($"  -> IdentityPasswordHasherBridge: VerifyOk={bridgeVerifyOk}, VerifyWrong={bridgeWrong}");

        var pbkdf2Default = Pbkdf2PasswordHasher.Default;
        var pbkdf2Digest = pbkdf2Default.HashPassword(bridgeCandidate.AsSpan());
        bool pbkdf2Rehash = pbkdf2Default.NeedsRehash(pbkdf2Digest);
        Console.WriteLine($"  -> Pbkdf2PasswordHasher.Default: Algorithm={pbkdf2Default.Algorithm}, NeedsRehash={pbkdf2Rehash}");

        await DemonstrateTestingUtilitiesAsync();
        Console.WriteLine("--------------------------------------------------------------------------------");
    }

    private static async Task DemonstratePasswordHasherAndSecretsAsync()
    {
        Console.WriteLine("\n[3] CompositePasswordHasher, Argon2id & LegacyPbkdf2:");
        var compositeHasher = new CompositePasswordHasher(
            primaryHasher: Pbkdf2PasswordHasher.Default,
            additionalHashers: [Argon2idPasswordHasher.Default, LegacyPbkdf2PasswordHasher.Default]);

        var candidateText = "CustPwd!" + CryptographicRandom.Shared.GetUrlSafeString(14);
        var primaryDigest = compositeHasher.HashPassword(candidateText.AsSpan());
        var verifyPrimary = compositeHasher.VerifyPassword(candidateText.AsSpan(), primaryDigest);

        var legacyArgonDigest = Argon2idPasswordHasher.Default.HashPassword(candidateText.AsSpan());
        var rehashNeeded = compositeHasher.VerifyPassword(candidateText.AsSpan(), legacyArgonDigest);
        Console.WriteLine($"  -> CompositePasswordHasher: Algorithm={compositeHasher.Algorithm}, Primary={verifyPrimary}, UpgradeSignal={rehashNeeded}");

        using var customArgon2 = new Argon2idPasswordHasher(memorySizeKb: 65536, iterations: 3, parallelism: 4);
        var argon2Digest = customArgon2.HashPassword(candidateText.AsSpan());
        bool argon2Rehash = customArgon2.NeedsRehash(argon2Digest);
        Console.WriteLine($"  -> Argon2idPasswordHasher: Algorithm={customArgon2.Algorithm}, NeedsRehash={argon2Rehash}");

        var customLegacy = new LegacyPbkdf2PasswordHasher(memorySizeKb: 32768, iterations: 2, parallelism: 4);
        var legacyDigest = customLegacy.HashPassword(candidateText.AsSpan());
        bool legacyRehash = customLegacy.NeedsRehash(legacyDigest);
        Console.WriteLine($"  -> LegacyPbkdf2PasswordHasher: Algorithm={customLegacy.Algorithm}, NeedsRehash={legacyRehash}");

        Console.WriteLine("\n[4] EnvironmentSecretStore & CompositeSecretResolver:");
        var envCfg = ShowcaseConfig.Create(
            ("Env:Endpoint", "Demo:Endpoint"),
            ("Env:FeatureFlag", "Feature:Beta"),
            ("Env:FeatureVal", "enabled"),
            ("Resolver:EnvRef", "env:Demo:Endpoint"),
            ("Resolver:MissingRef", "store:Missing"));
        var endpointName = ShowcaseConfig.Get(envCfg, "Env:Endpoint");
        var flagName = ShowcaseConfig.Get(envCfg, "Env:FeatureFlag");
        var flagValue = ShowcaseConfig.Get(envCfg, "Env:FeatureVal");

        var envStore = new EnvironmentSecretStore(prefix: "APP_");
        Environment.SetEnvironmentVariable("APP_DEMO_ENDPOINT", "https://internal.showcase.local");
        var resolvedEnv = await envStore.GetSecretAsync(endpointName);
        var setEnv = await envStore.SetSecretAsync(flagName, flagValue);
        Console.WriteLine($"  -> EnvironmentSecretStore: Get={resolvedEnv.IsSuccess} (Redacted={resolvedEnv.Value}), Set={setEnv.IsSuccess}");

        var resolver = new CompositeSecretResolver(envStore, envStore, allowRawSecrets: true);
        var rawExpr = "raw:InlineValue-" + CryptographicRandom.Shared.GetHexString(4);
        var rawRes = await resolver.ResolveAsync(rawExpr);
        var envRes = await resolver.ResolveAsync(ShowcaseConfig.Get(envCfg, "Resolver:EnvRef"));
        var storeRes = await resolver.ResolveAsync(ShowcaseConfig.Get(envCfg, "Resolver:MissingRef"));
        Console.WriteLine($"  -> CompositeSecretResolver: raw={rawRes.IsSuccess}, env={envRes.IsSuccess}, storeMissing={storeRes.IsSuccess}");

        Console.WriteLine("\n[5] InMemoryApiKeyStore & ApiKey Entity Lifecycle:");
        var apiKeyStore = new InMemoryApiKeyStore();
        var keyId = ApiKeyId.New();
        var apiKey = new ApiKey(
            Id: keyId,
            OwnerId: "user_enterprise_001",
            Name: "Integration Connector",
            DisplayPrefix: "ek_live_9f8a",
            HashedSecret: CryptographicRandom.Shared.GetHexString(32),
            CreatedAtUtc: DateTimeOffset.UtcNow,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(90),
            Scopes: new HashSet<string> { "read:data", "admin:keys" });

        _ = await apiKeyStore.SaveAsync(apiKey);
        var retrieved = await apiKeyStore.GetByIdAsync(keyId);
        _ = await apiKeyStore.RevokeAsync(keyId);
        var afterRevoke = await apiKeyStore.GetByIdAsync(keyId);
        Console.WriteLine($"  -> InMemoryApiKeyStore: Retrieved={retrieved.IsSuccess}, ActiveBefore={apiKey.IsActive()}, ActiveAfterRevoke={afterRevoke.Value.IsActive()}, HasScope={apiKey.HasScope("admin:keys")}");
    }

    private static async Task DemonstrateTestingUtilitiesAsync()
    {
        Console.WriteLine("\n[6] EricksonLopez.Security.Testing — Test Doubles & Assertions:");

        var fakeHasher = new FakePasswordHasher();
        var testInput = "Test!" + CryptographicRandom.Shared.GetUrlSafeString(10);
        var fakeDigest = fakeHasher.HashPassword(testInput.AsSpan());
        fakeHasher.SimulateNeedsRehash = true;
        bool needsRehashTrue = fakeHasher.NeedsRehash(fakeDigest);
        fakeHasher.SimulateNeedsRehash = false;
        var fakeVerifyResult = fakeHasher.VerifyPassword(testInput.AsSpan(), fakeDigest);
        Console.WriteLine($"  -> FakePasswordHasher: Verify={fakeVerifyResult}, NeedsRehashToggle={needsRehashTrue}");

        var fakeProtector = new FakeSecretProtector();
        var plainBytes = "SensitiveTestData"u8.ToArray();
        var fakeProtected = await fakeProtector.ProtectAsync(plainBytes);
        var fakeUnprotected = await fakeProtector.UnprotectAsync(fakeProtected.Value);
        fakeProtector.InjectedError = SecurityError.InvalidCiphertext("Simulated test failure");
        var injectedFailure = await fakeProtector.ProtectAsync(plainBytes);
        fakeProtector.InjectedError = null;
        Console.WriteLine($"  -> FakeSecretProtector: RoundTrip={fakeUnprotected.IsSuccess}, InjectedError={injectedFailure.IsFailure}");

        var fakeSecretStore = new FakeSecretStore();
        var fakeEntryName = "demo-entry-" + CryptographicRandom.Shared.GetHexString(4);
        _ = await fakeSecretStore.SetSecretAsync(fakeEntryName, "demo-value-" + CryptographicRandom.Shared.GetHexString(4));
        var gotFakeSecret = await fakeSecretStore.GetSecretAsync(fakeEntryName);
        Console.WriteLine($"  -> FakeSecretStore: Get={gotFakeSecret.IsSuccess}, Redacted={gotFakeSecret.Value}");

        var fakeKeyStore = new FakeKeyStore();
        using var testBuf = SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32));
        var testMeta = new KeyMetadata(KeyIdentifier.New(), KeyVersion.Initial, KeyPurpose.SecretProtection, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        using var testCryptoKey = new CryptographicKey(testMeta, testBuf);
        _ = await fakeKeyStore.SaveKeyAsync(testCryptoKey);
        using var loaded = (await fakeKeyStore.GetKeyAsync(testMeta.KeyId, testMeta.Version)).Value;
        _ = await fakeKeyStore.UpdateStatusAsync(testMeta.KeyId, testMeta.Version, KeyStatus.Retired);
        Console.WriteLine($"  -> FakeKeyStore: LoadedPurpose={loaded.Metadata.Purpose}");

        var detRng1 = new DeterministicRandomNumberGenerator(seed: 42);
        var detRng2 = new DeterministicRandomNumberGenerator(seed: 42);
        var r1 = new byte[16];
        var r2 = new byte[16];
        detRng1.Fill(r1);
        detRng2.Fill(r2);
        Console.WriteLine($"  -> DeterministicRNG: Reproducible={CryptographicOperations.FixedTimeEquals(r1, r2)}, NextInt={detRng1.GetInt32(0, 100)}");

        var mockHandler = new TestHttpMessageHandler("1234567890:5\r\n", HttpStatusCode.OK, "text/plain");
        using var mockHttp = new HttpClient(mockHandler);
        var resp = await mockHttp.GetAsync("https://api.pwnedpasswords.com/range/ABC12");
        var mockHttpOutcome = resp.StatusCode;
        Console.WriteLine($"  -> TestHttpMessageHandler: Status={mockHttpOutcome}, RequestCount={mockHandler.RequestCount}");

        var fakeLogger = new FakeLogger<FakeKeyStore>(minLevel: LogLevel.Debug);
        fakeLogger.LogInformation("Test: Key rotation completed for {Id}", new Redacted<string>("key_abc123"));
        fakeLogger.LogWarning("Test: Key approaching expiration in {Days} days", 7);
        fakeLogger.LogError("Test: Decryption failed");
        Console.WriteLine($"  -> FakeLogger: Count={fakeLogger.Count}, Entries={fakeLogger.Entries.Count}, Messages={fakeLogger.Messages.Count}, HasMsg={fakeLogger.HasMessage("rotation")}");
    }

    private sealed class CustomAuditedKeyStore(IKeyStore inner) : IKeyStore
    {
        public ValueTask<global::EricksonLopez.Result.Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            inner.SaveKeyAsync(key, cancellationToken);

        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default) =>
            inner.GetKeyAsync(keyId, version, cancellationToken);

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) =>
            inner.ListMetadataAsync(purpose, cancellationToken);

        public ValueTask<global::EricksonLopez.Result.Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default) =>
            inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }

    private sealed class CustomAuditedKmsWrappingProvider : IKmsKeyWrappingProvider, IDisposable
    {
        private readonly LocalAesGcmKmsKeyWrappingProvider _inner = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);

        public ValueTask<Result<byte[]>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextKey, ReadOnlyMemory<byte> associatedData = default, CancellationToken cancellationToken = default) =>
            _inner.WrapKeyAsync(plaintextKey, associatedData, cancellationToken);

        public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(ReadOnlyMemory<byte> wrappedKey, ReadOnlyMemory<byte> associatedData = default, CancellationToken cancellationToken = default) =>
            _inner.UnwrapKeyAsync(wrappedKey, associatedData, cancellationToken);

        public void Dispose() => _inner.Dispose();
    }

    private sealed class CustomMakerCheckerReplayStore : IMakerCheckerReplayStore
    {
        private readonly ConcurrentDictionary<string, DateTimeOffset> _entries = new(StringComparer.Ordinal);

        public bool TryConsumeGrant(string grantId, DateTimeOffset expiresAtUtc) =>
            _entries.TryAdd(grantId, expiresAtUtc);

        public ValueTask<bool> TryConsumeGrantAsync(string grantId, DateTimeOffset expiresAtUtc, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(_entries.TryAdd(grantId, expiresAtUtc));
    }

    private sealed class CustomDPoPReplayBackend : IDistributedDPoPReplayBackend
    {
        private readonly ConcurrentDictionary<string, DateTimeOffset> _entries = new(StringComparer.Ordinal);

        public Task<bool> TryStoreIfNotExistsAsync(string key, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromResult(_entries.TryAdd(key, DateTimeOffset.UtcNow.Add(ttl)));
    }

    private sealed class CustomInMemoryTokenRevocationStore : ITokenRevocationStore
    {
        private readonly ConcurrentDictionary<string, DateTimeOffset> _tokens = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, DateTimeOffset> _principals = new(StringComparer.Ordinal);

        public ValueTask<global::EricksonLopez.Result.Result> RevokeTokenAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            _tokens[jti] = expiresAt;
            return ValueTask.FromResult(global::EricksonLopez.Result.Result.Success());
        }

        public ValueTask<Result<bool>> IsTokenRevokedAsync(string jti, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<bool>.Success(_tokens.TryGetValue(jti, out var exp) && exp > DateTimeOffset.UtcNow));

        public ValueTask<global::EricksonLopez.Result.Result> RevokePrincipalAsync(string principalId, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            _principals[principalId] = expiresAt;
            return ValueTask.FromResult(global::EricksonLopez.Result.Result.Success());
        }

        public ValueTask<Result<bool>> IsPrincipalRevokedAsync(string principalId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<bool>.Success(_principals.TryGetValue(principalId, out var exp) && exp > DateTimeOffset.UtcNow));

        public ValueTask<Result<int>> PurgeExpiredAsync(CancellationToken cancellationToken = default)
        {
            int removed = 0;
            var now = DateTimeOffset.UtcNow;
            foreach (var kv in _tokens)
            {
                if (kv.Value <= now && _tokens.TryRemove(kv.Key, out _)) removed++;
            }

            foreach (var kv in _principals)
            {
                if (kv.Value <= now && _principals.TryRemove(kv.Key, out _)) removed++;
            }

            return ValueTask.FromResult(Result<int>.Success(removed));
        }
    }

    private sealed class CustomHmacSignatureEngine : IDigitalSignatureEngine
    {
        private readonly byte[] _ephemeralMaterial = RandomNumberGenerator.GetBytes(32);

        public global::EricksonLopez.Result.Result Sign(ReadOnlySpan<byte> payload, KeyIdentifier keyId, Span<byte> signatureDestination, out int bytesWritten)
        {
            if (signatureDestination.Length < 32)
            {
                bytesWritten = 0;
                return SecurityError.BufferTooSmall("Need 32 bytes.");
            }

            HMACSHA256.HashData(_ephemeralMaterial, payload, signatureDestination[..32]);
            bytesWritten = 32;
            return global::EricksonLopez.Result.Result.Success();
        }

        public global::EricksonLopez.Result.Result Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, KeyIdentifier keyId)
        {
            if (signature.Length != 32)
            {
                return SecurityError.InvalidToken("Invalid HMAC length.");
            }

            Span<byte> expected = stackalloc byte[32];
            HMACSHA256.HashData(_ephemeralMaterial, payload, expected);
            return CryptographicOperations.FixedTimeEquals(expected, signature)
                ? global::EricksonLopez.Result.Result.Success()
                : SecurityError.AuthenticationTagMismatch("HMAC mismatch.");
        }
    }
}
