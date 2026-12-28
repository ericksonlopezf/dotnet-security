// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Mfa;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level3_RealWorldUseCases : ILevel
{
    public int LevelNumber => 3;

    public string Title => "Real-World Scenarios (Rotation, KMS Wrapping, Dual-Control, MFA & Guards)";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 3: REAL-WORLD PRODUCTION USE CASES & SCENARIOS");
        Console.WriteLine("================================================================================");

        var services = new ServiceCollection();
        services.AddEricksonLopezSecurity();
        services.AddSecurityMfa();
        await using var provider = services.BuildServiceProvider();

        var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
        var secretProtector = provider.GetRequiredService<ISecretProtector>();
        using var tokenProtectionKey = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.TokenProtection)).Value;
        var apiKeyGenerator = provider.GetRequiredService<IApiKeyGenerator>();
        var tokenHasher = provider.GetRequiredService<ITokenHasher>();
        var totpService = provider.GetRequiredService<ITotpService>();

        Console.WriteLine("\n[1] SCENARIO 1: Cryptographic Key Rotation & Base64Url Envelope Protection");

        using var keyV1 = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        var recordBytes = Encoding.UTF8.GetBytes("TaxRef=demo-" + CryptographicRandom.Shared.GetHexString(6));
        var encryptedWithV1 = (await secretProtector.ProtectAsync(recordBytes, KeyPurpose.SecretProtection)).Value;

        using var keyV2 = (await keyLifecycle.RotateKeyAsync(KeyPurpose.SecretProtection)).Value;
        var historicalDecrypted = await secretProtector.UnprotectAsync(encryptedWithV1);
        Console.WriteLine($"  -> Rotated v{keyV1.Metadata.Version} -> v{keyV2.Metadata.Version}; Historical Decrypted={historicalDecrypted.IsSuccess} ({historicalDecrypted.Value.Length}b)");

        var syncBytes = secretProtector.Protect(recordBytes, KeyPurpose.SecretProtection).Value;
        _ = secretProtector.Unprotect(syncBytes);

        using var protectedRecord = new ProtectedSecret(keyV2.Metadata.KeyId, keyV2.Metadata.Version, encryptedWithV1);
        var deferredUnprotect = await protectedRecord.UnprotectAsync(secretProtector);
        Console.WriteLine($"  -> ProtectedSecret: {new Redacted<ProtectedSecret>(protectedRecord)}, DeferredOk={deferredUnprotect.IsSuccess}");

        // AesGcmSecretProtector ProtectToBase64Url / UnprotectFromBase64Url
        var encKeyProvider = provider.GetRequiredService<IEncryptionKeyProvider>();
        var directProtector = new AesGcmSecretProtector(encKeyProvider);
        var b64Envelope = directProtector.ProtectToBase64Url(recordBytes, KeyPurpose.SecretProtection).Value;
        var b64Recovered = directProtector.UnprotectFromBase64Url(b64Envelope);
        Console.WriteLine($"  -> AesGcmSecretProtector Base64Url: ProtectedLen={b64Envelope.Length}, RecoveredOk={b64Recovered.IsSuccess}");

        Console.WriteLine("\n[2] SCENARIO 2: Scoped API Keys, VersionedCredentialHmacService & ServiceCredentialEvaluator");

        var apiKeyStore = new InMemoryApiKeyStore();
        var apiKeyValidator = new ApiKeyValidator(apiKeyStore, tokenHasher);
        var issuance = apiKeyGenerator.GenerateApiKey(
            ownerId: "tenant_fintech_enterprise_42",
            name: "Core Integration Connector",
            prefix: "ek_live",
            lifetime: TimeSpan.FromDays(90),
            scopes: new HashSet<string> { "payments:process", "accounts:read" });
        await apiKeyStore.SaveAsync(issuance.Key);
        var authResult = await apiKeyValidator.ValidateApiKeyAsync(issuance.PlaintextApiKey);
        Console.WriteLine($"  -> ApiKeyValidator: Authorized={authResult.IsSuccess}, DisplayPrefix={issuance.Key.DisplayPrefix}");

        // VersionedCredentialHmacService + ServiceCredentialEvaluator
        var hmacOpts = new VersionedCredentialHmacOptions
        {
            HkdfDomainPrefix = "ericksonlopez.showcase.hmac.v1",
            ActivePepperVersion = 1,
        };
        hmacOpts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));

        using var hmacService = new VersionedCredentialHmacService(hmacOpts);
        var credentialInput = CryptographicRandom.Shared.GetUrlSafeString(24);
        var digestHex = hmacService.ComputeHmac("session-digest", credentialInput.AsSpan());
        bool isVerified = hmacService.VerifyHmac("session-digest", credentialInput.AsSpan(), digestHex.AsSpan());

        var generatedBackups = hmacService.GenerateBackupCodes(2);
        var firstBackup = generatedBackups[0];
        var backupDigest = hmacService.ComputeBackupCodeHmac(firstBackup.PlaintextCode.AsSpan());
        bool backupOk = hmacService.VerifyBackupCode(firstBackup.PlaintextCode.AsSpan(), backupDigest.AsSpan());

        var issuedServiceCred = hmacService.IssueServiceCredential("sk_live");
        var computedCredDigest = hmacService.ComputeServiceCredentialHmac(issuedServiceCred.PlaintextCredential.AsSpan());
        var evaluator = new ServiceCredentialEvaluator(hmacService);
        bool prefixOk = evaluator.TryExtractKeyPrefix(issuedServiceCred.PlaintextCredential.AsSpan(), out var extractedPrefix);
        var credRecord = new ServiceCredentialRecord(
            CredentialId: CryptographicRandom.Shared.GetHexString(32),
            PrincipalId: "svc-showcase-42",
            KeyPrefix: issuedServiceCred.KeyPrefix,
            SecretHmacHex: computedCredDigest,
            PepperVersion: issuedServiceCred.PepperVersion,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(30),
            GraceUntilUtc: null,
            IsRevoked: false,
            AllowedCidrs: ["203.0.113.0/24"],
            TenantId: "tenant-42",
            CompanyId: null,
            Scopes: ["payments:process"]);
        var evalResult = evaluator.Evaluate(issuedServiceCred.PlaintextCredential.AsSpan(), credRecord, "203.0.113.42");
        Console.WriteLine($"  -> VersionedCredentialHmacService: Verify={isVerified}, BackupOk={backupOk}, PrefixOk={prefixOk} ({extractedPrefix}), EvalOk={evalResult.IsSuccess}");

        Console.WriteLine("\n[3] SCENARIO 3: Maker-Checker Dual-Control Approval Grants:");
        var replayStore = new InMemoryMakerCheckerReplayStore();
        using var mcValidator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), TimeProvider.System, replayStore);

        var approverId = Guid.NewGuid();
        var actorId = Guid.NewGuid();
        var companyId = Guid.NewGuid();
        var payloadDigest = Convert.ToHexStringLower(SHA256.HashData("transfer:25000"u8));

        var g1 = mcValidator.IssueGrant(approverId, actorId, companyId, "wire:execute", TimeSpan.FromMinutes(5)).Value;
        var g2 = mcValidator.IssueGrant(approverId, actorId, companyId, "wire:execute", "wire-101", payloadDigest, TimeSpan.FromMinutes(5)).Value;
        var g3 = mcValidator.IssueGrant("maker-1", "checker-2", "ledger:export", TimeSpan.FromMinutes(5)).Value;
        var g4 = mcValidator.IssueGrant("maker-1", "checker-2", "ledger:export", "batch-99", payloadDigest, TimeSpan.FromMinutes(5)).Value;

        var v1 = mcValidator.Validate(g1.AsSpan(), actorId, companyId, "wire:execute");
        var v2 = mcValidator.Validate(g2.AsSpan(), actorId, companyId, "wire:execute", "wire-101", payloadDigest);
        var v3 = await mcValidator.ValidateAsync(g3, "maker-1", "ledger:export", CancellationToken.None);
        var v4 = await mcValidator.ValidateGrantAsync(g4, "maker-1", "ledger:export", "batch-99", payloadDigest, CancellationToken.None);

        var g5 = mcValidator.IssueGrant(approverId, actorId, companyId, "wire:approve").Value;
        var v5 = await mcValidator.ValidateAsync(g5, actorId, companyId, "wire:approve");
        var g6 = mcValidator.IssueGrant(approverId, actorId, companyId, "wire:approve", "wire-202", payloadDigest).Value;
        var v6 = await mcValidator.ValidateAsync(g6, actorId, companyId, "wire:approve", "wire-202", payloadDigest);

        bool directConsumeSync = replayStore.TryConsumeGrant("manual-grant-1", DateTimeOffset.UtcNow.AddMinutes(5));
        bool directConsumeAsync = await replayStore.TryConsumeGrantAsync("manual-grant-2", DateTimeOffset.UtcNow.AddMinutes(5));
        Console.WriteLine($"  -> MakerCheckerGrantValidator: All 6 validation paths={v1.IsSuccess && v2.IsSuccess && v3.IsSuccess && v4.IsSuccess && v5.IsSuccess && v6.IsSuccess}, ReplayStore={directConsumeSync && directConsumeAsync}");

        Console.WriteLine("\n[4] SCENARIO 4: LocalAesGcmKmsKeyWrappingProvider, RsaKeyEnvelopeProtector & RsaKeyRing:");
        using var localKms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        var dek = RandomNumberGenerator.GetBytes(32);
        var kmsAad = "tenant-42:dek"u8.ToArray();
        var wrappedDek = (await localKms.WrapKeyAsync(dek, kmsAad)).Value;
        using (var unwrappedDek = (await localKms.UnwrapKeyAsync(wrappedDek, kmsAad)).Value)
        {
            Console.WriteLine($"  -> LocalAesGcmKmsKeyWrappingProvider: Unwrapped={unwrappedDek.Length} bytes");
        }
        localKms.RotateKek(RandomNumberGenerator.GetBytes(32));

        var rsaCfg = ShowcaseConfig.Create(
            ("Rsa:Sign1", "rsa-signing-1"),
            ("Rsa:Sign2", "rsa-signing-2"),
            ("Rsa:Main1", "rsa-main-1"),
            ("Rsa:Main2", "rsa-main-2"),
            ("Rsa:Main3", "rsa-main-3"),
            ("Rsa:Main4", "rsa-main-4"),
            ("Rsa:ExtPub", "rsa-ext-pub"));
        var signId1 = ShowcaseConfig.Get(rsaCfg, "Rsa:Sign1");
        var signId2 = ShowcaseConfig.Get(rsaCfg, "Rsa:Sign2");
        var mainId1 = ShowcaseConfig.Get(rsaCfg, "Rsa:Main1");
        var mainId2 = ShowcaseConfig.Get(rsaCfg, "Rsa:Main2");
        var mainId3 = ShowcaseConfig.Get(rsaCfg, "Rsa:Main3");
        var mainId4 = ShowcaseConfig.Get(rsaCfg, "Rsa:Main4");
        var extPubId = ShowcaseConfig.Get(rsaCfg, "Rsa:ExtPub");

        var rsaEnvelope = new RsaKeyEnvelopeProtector(localKms);
        var bindingAad = rsaEnvelope.BuildKeyBindingAssociatedData(signId1, "issuer-prod"u8);
        var wrappedRsa = (await rsaEnvelope.GenerateAndWrapKeyAsync(signId1, 2048, "issuer-prod"u8.ToArray())).Value;
        using var ephemeralRsa = RSA.Create(2048);
        var wrappedExisting = (await rsaEnvelope.WrapExistingKeyAsync(signId2, ephemeralRsa, "issuer-prod"u8.ToArray())).Value;

        var unwrappedParams = (await rsaEnvelope.UnwrapToRsaParametersAsync(signId1, wrappedRsa.WrappedPrivateKeyPkcs8, "issuer-prod"u8.ToArray())).Value;
        RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref unwrappedParams);

        using var rsaRingFromWrapped = (await rsaEnvelope.CreateKeyRingFromWrappedAsync(signId1, wrappedRsa.WrappedPrivateKeyPkcs8, "issuer-prod"u8.ToArray())).Value;
        var activatedDesc = (await rsaEnvelope.UnwrapAndActivateInKeyRingAsync(rsaRingFromWrapped, signId2, wrappedExisting.WrappedPrivateKeyPkcs8, TimeSpan.FromMinutes(10), "issuer-prod"u8.ToArray())).Value;

        using var rsaRing = RsaKeyRing.CreateEphemeral(mainId1, 2048);
        var (_, exportedParams) = rsaRing.ExportActiveSigningParameters();
        var exportedPub = rsaRing.ExportActivePublicKey();
        _ = exportedPub.ToRsaParameters();
        var valKeys = rsaRing.GetValidationKeys();
        var sigBytes = rsaRing.SignDataSha256("jwt-payload"u8);
        bool sigValid = rsaRing.VerifyDataSha256("jwt-payload"u8, sigBytes);
        _ = rsaRing.GenerateAndActivateKey(mainId2, 2048, TimeSpan.FromMinutes(5));
        using var rotRsa = RSA.Create(2048);
        _ = rsaRing.RegisterRotatedKey(mainId3, rotRsa.ExportParameters(includePrivateParameters: true), TimeSpan.FromMinutes(5));
        _ = rsaRing.RegisterPublicValidationKeyPem(extPubId, rotRsa.ExportSubjectPublicKeyInfoPem(), DateTimeOffset.UtcNow.AddDays(30));
        bool removedExt = rsaRing.RemoveValidationKey(extPubId);

        var ringProvider = new RsaKeyRingProvider(rsaRing);
        var (activeKid, _) = ringProvider.GetActiveSigningKey();
        _ = ringProvider.GetValidationKeys();
        _ = ringProvider.SignDataSha256("doc-1"u8);
        var (signedKid, _) = ringProvider.SignDataWithActiveKeySha256("doc-2"u8);
        _ = ringProvider.RotateSigningKey(mainId4, rotRsa.ExportParameters(includePrivateParameters: true));
        Console.WriteLine($"  -> RSA Key Ring & Envelope: BindingAad={bindingAad.Length}b, Activated={new Redacted<string>(activatedDesc.KeyId)}, SigValid={sigValid}, ValKeys={valKeys.Count}, RemovedExt={removedExt}, ActiveKid={activeKid}, SignedKid={signedKid}");

        Console.WriteLine("\n[5] SCENARIO 5: Multi-Factor Authentication (TOTP, HOTP & Recovery Codes):");
        var rawMfaBytes = totpService.GenerateSecretKey(byteLength: 20);
        var b32 = Base32Encoding.ToBase32String(rawMfaBytes);
        bool tryDec = Base32Encoding.TryDecode(b32, out var decBytes);
        var lenientDec = Base32Encoding.DecodeLenient(b32.ToLowerInvariant());
        var hotpVal = TotpService.ComputeHotpCode(rawMfaBytes, counter: 42, digits: 6, TotpHashAlgorithm.Sha256);

        var setupInfo = totpService.GenerateSetupInfo("EricksonLopez Platform", "security.officer@enterprise.com");
        var customTotpOpts = new TotpOptions { Digits = 8, PeriodSeconds = 60, Algorithm = TotpHashAlgorithm.Sha256, AllowedDriftSteps = 2, PreventReplay = true };
        var currentTotp = totpService.ComputeCode(setupInfo.SecretKey, DateTimeOffset.UtcNow, customTotpOpts);
        bool syncMfaVerified = totpService.VerifyCode(setupInfo.SecretKey, currentTotp, DateTimeOffset.UtcNow, customTotpOpts);
        var concreteTotp = (TotpService)totpService;
        bool isMfaVerified = await concreteTotp.VerifyCodeAsync(setupInfo.SecretKey, currentTotp, DateTimeOffset.UtcNow, customTotpOpts);

        var pepperMaterial = RandomNumberGenerator.GetBytes(32);
        using var recGen = new RecoveryCodeGenerator(pepperMaterial);
        var recCodes = recGen.GenerateCodes(count: 3, codeLength: 16);
        var recDigest = recGen.ComputeCodeHash(recCodes[0]);
        bool recVerify = recGen.VerifyRecoveryCode(recCodes[0], recDigest);
        var remainingRecs = new List<string> { recDigest, recGen.ComputeCodeHash(recCodes[1]) };
        bool consumedInstance = recGen.TryConsumeRecoveryCode(recCodes[0], remainingRecs);

        var staticDigest = RecoveryCodeGenerator.HashCode(recCodes[2]);
        bool staticVerified = RecoveryCodeGenerator.VerifyCode(recCodes[2], staticDigest);
        var keyedDigest = recGen.ComputeCodeHash(recCodes[1]);
        bool keyedVerified = RecoveryCodeGenerator.VerifyCode(recCodes[1], keyedDigest, pepperMaterial);
        var staticList = new List<string> { staticDigest };
        bool consumedStatic = RecoveryCodeGenerator.TryConsumeCode(recCodes[2], staticList);
        var keyedList = new List<string> { keyedDigest };
        bool consumedKeyed = RecoveryCodeGenerator.TryConsumeCode(recCodes[1], keyedList, pepperMaterial);
        Console.WriteLine($"  -> MFA: Base32={tryDec && lenientDec.Length == decBytes.Length}, HOTP={new Redacted<string>(hotpVal)}, TOTP={syncMfaVerified && isMfaVerified}, Recovery={recVerify && staticVerified && keyedVerified && consumedInstance && consumedStatic && consumedKeyed}");

        Console.WriteLine("\n[6] SCENARIO 6: PciDataGuard & BinaryImageInspector:");
        var pspGatewayId = "tok_psp_" + CryptographicRandom.Shared.GetHexString(12);
        var pspValid = PciDataGuard.ValidatePaymentToken(pspGatewayId);
        var cleanNoteCheck = PciDataGuard.ValidateNoCardholderData("Invoice payment via PSP gateway.");
        // Synthesize a test Luhn-valid 16-digit sample at runtime (never literal PAN)
        var testPanDigits = BuildSyntheticLuhnDemoNumber();
        bool detectedPan = PciDataGuard.ContainsLuhnPan(testPanDigits);
        bool detectedTrack = PciDataGuard.ContainsTrackData(";4111111111111111=281210100000?");
        string scrubbedNote = PciDataGuard.RedactPanSequences("Memo ref " + testPanDigits);
        Console.WriteLine($"  -> PciDataGuard: PspTokenOk={pspValid.IsSuccess}, CleanNoteOk={cleanNoteCheck.IsSuccess}, PanDetected={detectedPan}, TrackDetected={detectedTrack}, Scrubbed='{scrubbedNote}'");

        byte[] minimalPng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR length=13
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
            0x08, 0x02, 0x00, 0x00, 0x00,                   // 8-bit RGB
            0x00, 0x00, 0x00, 0x00,                         // IHDR CRC
            0x00, 0x00, 0x00, 0x01, 0x49, 0x44, 0x41, 0x54, // IDAT length=1
            0x00,                                           // payload
            0x00, 0x00, 0x00, 0x00,                         // IDAT CRC
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND length=0
            0x00, 0x00, 0x00, 0x00                          // IEND CRC
        ];
        var imgMeta = BinaryImageInspector.Inspect(minimalPng, ImageSecurityPolicy.Default, "avatar.png");
        Console.WriteLine($"  -> BinaryImageInspector: Valid={imgMeta.IsSuccess}, Mime={imgMeta.Value.MimeType}, {imgMeta.Value.WidthPx}x{imgMeta.Value.HeightPx}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }

    private static string BuildSyntheticLuhnDemoNumber()
    {
        Span<int> digits = stackalloc int[16];
        digits[0] = 4;
        for (int i = 1; i < 15; i++)
        {
            digits[i] = RandomNumberGenerator.GetInt32(0, 10);
        }

        int sum = 0;
        for (int i = 14; i >= 0; i--)
        {
            int d = digits[i];
            if ((14 - i) % 2 == 0)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
        }

        digits[15] = (10 - (sum % 10)) % 10;
        Span<char> chars = stackalloc char[16];
        for (int i = 0; i < 16; i++)
        {
            chars[i] = (char)('0' + digits[i]);
        }

        return new string(chars);
    }
}
