// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Policies;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level2_FullConfiguration : ILevel
{
    public int LevelNumber => 2;

    public string Title => "Complete Configuration, Envelopes, Policies & AOT Serialization";

    Task ILevel.RunAsync() => RunAsync();

    public static void Run() => RunAsync().GetAwaiter().GetResult();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 2: COMPREHENSIVE CONFIGURATION, POLICIES, ENVELOPES & NATIVE AOT");
        Console.WriteLine("================================================================================");

        // 1. Enterprise Security Policies Definition
        Console.WriteLine("\n[1] Fine-Tuning Enterprise Security Policies:");

        var customPasswordPolicy = new PasswordPolicy(
            MinimumLength: 14,
            MaximumLength: 128,
            RequireDigit: true,
            RequireUppercase: true,
            RequireLowercase: true,
            RequireNonAlphanumeric: true,
            MaxConsecutiveRepeatedChars: 3);

        var candidateStrong = "Ent#2026!" + CryptographicRandom.Shared.GetUrlSafeString(10);
        var candidateWeak = "a1!";
        var passwordEvaluationValid = customPasswordPolicy.Validate(candidateStrong);
        var passwordEvaluationWeak = customPasswordPolicy.Validate(candidateWeak);

        Console.WriteLine($"  -> Policy Validation (strong candidate): {(passwordEvaluationValid.IsSuccess ? "PASSED" : "FAILED")}");
        Console.WriteLine($"  -> Policy Validation (weak candidate): {(passwordEvaluationWeak.IsSuccess ? "PASSED" : "FAILED")} ({passwordEvaluationWeak.Error.Description})");

        var rotationPolicy = new KeyRotationPolicy(
            RotationInterval: TimeSpan.FromDays(30),
            RetirementGracePeriod: TimeSpan.FromDays(90));

        var apiKeyPolicy = new ApiKeyPolicy(
            SecretByteLength: 32,
            MaxLifetime: TimeSpan.FromDays(90));

        Console.WriteLine($"  -> Key Rotation Policy: Interval={rotationPolicy.RotationInterval.TotalDays}d, GracePeriod={rotationPolicy.RetirementGracePeriod.TotalDays}d");
        Console.WriteLine($"  -> ApiKey Policy: SecretEntropy={apiKeyPolicy.SecretByteLength * 8} bits, MaxLifetime={apiKeyPolicy.MaxLifetime?.TotalDays}d");

        var tokenPolicy = new TokenPolicy(MinimumByteLength: 32, MaxLifetime: TimeSpan.FromDays(15));
        var validOpaque = new OpaqueToken(CryptographicRandom.Shared.GetUrlSafeString(36));
        var shortOpaque = new OpaqueToken(CryptographicRandom.Shared.GetHexString(8));
        var tokenValidPass = tokenPolicy.Validate(validOpaque);
        var tokenValidFail = tokenPolicy.Validate(shortOpaque);
        Console.WriteLine($"  -> TokenPolicy.Default: MinBytes={TokenPolicy.Default.MinimumByteLength}, MaxLifetime={TokenPolicy.Default.MaxLifetime?.TotalDays}d");
        Console.WriteLine($"  -> TokenPolicy Validate (valid): {(tokenValidPass.IsSuccess ? "PASSED" : "FAILED")}");
        Console.WriteLine($"  -> TokenPolicy Validate (short): {(tokenValidFail.IsSuccess ? "PASSED" : "FAILED")} ({tokenValidFail.Error.Description})");

        // 1b. Enumerations & Wire Formats
        Console.WriteLine("\n[1b] Enumerations & Wire Format Codecs:");
        Console.WriteLine($"  -> KeyPurpose: {string.Join(", ", Enum.GetNames<KeyPurpose>())}");
        Console.WriteLine($"  -> KeyStatus: {string.Join(", ", Enum.GetNames<KeyStatus>())}");
        Console.WriteLine($"  -> PasswordHashAlgorithm: {string.Join(", ", Enum.GetNames<PasswordHashAlgorithm>())}");
        Console.WriteLine($"  -> AeadAlgorithm: {string.Join(", ", Enum.GetNames<AeadAlgorithm>())}");

        var planeWire = SecurityPlane.Tenant.ToWireCode();
        _ = SecurityPlaneWireFormat.TryParseWireCode(planeWire, out var parsedPlane);
        var aalWire = AuthenticationAssuranceLevel.Aal2.ToWireCode();
        _ = AuthenticationAssuranceLevelWireFormat.TryParseWireCode(aalWire, out var parsedAal);
        Console.WriteLine($"  -> Wire Formats: Plane={planeWire}->{parsedPlane}, AAL={aalWire}->{parsedAal}");

        // 1c. Cryptographic Value Objects
        Console.WriteLine("\n[1c] Cryptographic Value Objects — KeyIdentifier, Nonce, Salt, SecurityStamp, PasswordHash:");
        var prefixedIdentifier = KeyIdentifier.Prefixed("key_sec");
        bool idParsed = KeyIdentifier.TryCreate("existing-id-abc123", out var parsedIdentifier);
        Console.WriteLine($"  -> KeyIdentifier.Prefixed: {prefixedIdentifier.Value} | TryCreate={idParsed} ({parsedIdentifier})");

        var nonceBytes = new byte[Nonce.AesGcmStandardLength];
        CryptographicRandom.Shared.Fill(nonceBytes);
        var nonceObj = new Nonce(nonceBytes);
        var nonceCopy = new Nonce(nonceObj.Span);
        Console.WriteLine($"  -> Nonce: Length={nonceObj.Length}, Equality={nonceObj == nonceCopy}");

        var saltBytes = new byte[Salt.DefaultLength];
        CryptographicRandom.Shared.Fill(saltBytes);
        var saltObj = new Salt(saltBytes);
        Console.WriteLine($"  -> Salt: Length={saltObj.Length} bytes, DefaultLength={Salt.DefaultLength}");

        var stamp1 = SecurityStamp.New();
        var stamp2 = SecurityStamp.New();
        bool stampParsed = SecurityStamp.TryCreate("existing-stamp-abc123", out var parsedStamp);
        Console.WriteLine($"  -> SecurityStamp: Unique={stamp1 != stamp2}, TryCreate={stampParsed} ({parsedStamp})");

        var sampleHashed = Pbkdf2PasswordHasher.Default.HashPassword(candidateStrong.AsSpan());
        var pwdHashObj = new PasswordHash(sampleHashed);
        Console.WriteLine($"  -> PasswordHash (redacted): {new Redacted<PasswordHash>(pwdHashObj)}");

        // 2. Direct AEAD Engine Selection & Thread-Cache Purge
        Console.WriteLine("\n[2] Direct AEAD Engine Selection (AES-256-GCM, ChaCha20-Poly1305, HKDF-AES-GCM):");
        var rawMaterial = RandomNumberGenerator.GetBytes(32);
        var rawPlaintext = Encoding.UTF8.GetBytes("Payload requiring AEAD authenticated encryption.");
        var aadBytes = Encoding.UTF8.GetBytes("TenantId=org_acme_corp_01");

        var aesEngine = AesGcmEncryptionEngine.Shared;
        var aesEncrypted = aesEngine.Encrypt(rawPlaintext, rawMaterial, aadBytes).Value;
        Console.WriteLine($"  -> [AES-256-GCM] Ciphertext={aesEncrypted.Ciphertext.Length}b, Tag={aesEncrypted.Tag.Length}b, Nonce={aesEncrypted.Nonce.Length}b");
        AesGcmEncryptionEngine.PurgeCurrentThreadCache();

        var chachaEngine = ChaCha20Poly1305EncryptionEngine.Shared;
        var chachaEncrypted = chachaEngine.Encrypt(rawPlaintext, rawMaterial, aadBytes).Value;
        Console.WriteLine($"  -> [ChaCha20-Poly1305] Ciphertext={chachaEncrypted.Ciphertext.Length}b");
        ChaCha20Poly1305EncryptionEngine.PurgeCurrentThreadCache();

        // AesGcmAuthenticatedEncryptionEngine packed segments + PurgeCurrentThreadCache
        var aeadSegmentEngine = AesGcmAuthenticatedEncryptionEngine.Shared;
        var packedAad = AesGcmAuthenticatedEncryptionEngine.PackAssociatedData("tenant-42", "billing-ledger", "v1");
        var packedEnc = aeadSegmentEngine.EncryptWithPackedAssociatedData(rawPlaintext, rawMaterial, "tenant-42", "billing-ledger").Value;
        var packedPlainDest = new byte[rawPlaintext.Length];
        var packedDec = aeadSegmentEngine.DecryptWithPackedAssociatedData(
            packedEnc.Ciphertext.Span,
            rawMaterial,
            packedEnc.Nonce.Span,
            packedEnc.Tag.Span,
            packedPlainDest,
            out int packedWritten,
            "tenant-42",
            "billing-ledger");
        var packedB64 = aeadSegmentEngine.EncryptToPackedBase64WithSegments("Segment-Bound-Payload", rawMaterial, "tenant-42", "scope-a").Value;
        var unpackedB64 = aeadSegmentEngine.DecryptFromPackedBase64WithSegments(packedB64, rawMaterial, "tenant-42", "scope-a");
        AesGcmAuthenticatedEncryptionEngine.PurgeCurrentThreadCache();
        Console.WriteLine($"  -> [AesGcmAuthenticatedEncryptionEngine] PackedAad={packedAad.Length}b, DecryptOk={packedDec.IsSuccess} ({packedWritten}b), SegB64Ok={unpackedB64.IsSuccess}");

        // HkdfAesGcmEncryptionEngine associated-data helpers
        var hkdfEngine = HkdfAesGcmEncryptionEngine.Shared;
        var hkdfBin = hkdfEngine.EncryptWithAssociatedData(rawPlaintext, rawMaterial, aadBytes).Value;
        _ = hkdfEngine.DecryptWithAssociatedData(hkdfBin, rawMaterial, aadBytes);
        var hkdfCtxBin = hkdfEngine.EncryptWithAssociatedData(rawPlaintext, rawMaterial, "ctx:ledger:v1").Value;
        _ = hkdfEngine.DecryptWithAssociatedData(hkdfCtxBin, rawMaterial, "ctx:ledger:v1");
        var hkdfStr = hkdfEngine.EncryptStringWithAssociatedData("HKDF-AAD-String", rawMaterial, aadBytes).Value;
        _ = hkdfEngine.DecryptStringWithAssociatedData(hkdfStr, rawMaterial, aadBytes);
        var hkdfCtxStr = hkdfEngine.EncryptStringWithAssociatedData("HKDF-Context-String", rawMaterial, "ctx:ledger:v1").Value;
        _ = hkdfEngine.DecryptStringWithAssociatedData(hkdfCtxStr, rawMaterial, "ctx:ledger:v1");
        Console.WriteLine($"  -> [HKDF-AES-GCM] Substrate={HkdfAesGcmEncryptionEngine.SubstrateDescription}, QuantumResistant={HkdfAesGcmEncryptionEngine.IsQuantumResistant}");

        // HmacBlindIndexService ComputeExactBlindIndex overloads
        using var blindIndex = new HmacBlindIndexService(rawMaterial);
        var exactIdx1 = blindIndex.ComputeExactBlindIndex("officer@enterprise.com");
        var exactIdx2 = blindIndex.ComputeExactBlindIndex("officer@enterprise.com", "tenant_42:users.email");
        Console.WriteLine($"  -> [HmacBlindIndexService] Exact={exactIdx1.Length} chars, DomainSeparated={exactIdx2.Length} chars");

        // 3. Binary Security Envelope Serialization & CanonicalBase64Url
        Console.WriteLine("\n[3] Binary Envelope Serialization & RFC 4648 CanonicalBase64Url:");
        var serializer = BinarySecurityEnvelopeSerializer.Shared;
        var envelope = new SecurityEnvelope(
            FormatVersion: SecurityEnvelope.CurrentFormatVersion,
            Algorithm: AeadAlgorithm.Aes256Gcm,
            KeyId: KeyIdentifier.New(),
            KeyVersion: KeyVersion.Initial,
            Nonce: aesEncrypted.Nonce,
            Tag: aesEncrypted.Tag,
            Ciphertext: aesEncrypted.Ciphertext,
            AssociatedData: aadBytes);

        var serializedEnvelope = serializer.Serialize(envelope);
        var spanBuffer = new byte[serializedEnvelope.Length + 64];
        bool trySerializeOk = serializer.TrySerialize(envelope, spanBuffer, out int bytesWrittenToSpan);
        var restoredEnvelope = serializer.Deserialize(serializedEnvelope).Value;
        Console.WriteLine($"  -> Envelope: Size={serializedEnvelope.Length}b, TrySerialize={trySerializeOk} ({bytesWrittenToSpan}b), CipherLen={restoredEnvelope.CiphertextLength}, HasAAD={restoredEnvelope.HasAssociatedData}");

        var b64Url = CanonicalBase64Url.Encode(serializedEnvelope);
        bool hasNonCanonicalBits = CanonicalBase64Url.HasNonCanonicalPaddingBits(b64Url);
        var decodedCanonical = CanonicalBase64Url.DecodeStrict(b64Url);
        Console.WriteLine($"  -> CanonicalBase64Url: EncodedLen={b64Url.Length}, NonCanonicalBits={hasNonCanonicalBits}, RoundTripBytes={decodedCanonical.Length}");

        // 4. VersionedAesGcmSecretProtector & VersionedSecretProtectorOptions
        Console.WriteLine("\n[4] VersionedAesGcmSecretProtector — Key Versioning, Anti-Rollback & All Overloads:");
        var v1Master = RandomNumberGenerator.GetBytes(32);
        var v2Master = RandomNumberGenerator.GetBytes(32);
        var vProtectorOpts = new VersionedSecretProtectorOptions
        {
            HkdfDomainPrefix = "ericksonlopez.showcase.secrets.v1",
            ActiveKeyVersion = 1,
            MinimumDecryptionKeyVersion = 1,
            RequireAssociatedData = true,
        };
        vProtectorOpts.AddMasterKeyFromEncoded(1, Convert.ToBase64String(v1Master));

        using var versionedProtector = new VersionedAesGcmSecretProtector(vProtectorOpts);
        var aadStruct = AuthenticatedContext.ForPurpose("showcase", "pii", ("tenant", "t-42"));
        var aadSpan = "tenant=t-42"u8;
        const string aadCtx = "tenant:t-42";

        var env1 = versionedProtector.Protect(rawPlaintext, "pii", aadStruct).Value;
        _ = versionedProtector.Unprotect(env1.Ciphertext, "pii", aadStruct, expectedKeyVersion: 1);
        var envSpan = versionedProtector.Protect(rawPlaintext, "pii", aadSpan).Value;
        _ = versionedProtector.Protect(rawPlaintext, "pii", aadCtx);

        var strEnv1 = versionedProtector.ProtectString("Versioned-Secret-Text", "pii", aadStruct).Value;
        _ = versionedProtector.UnprotectString(strEnv1.Ciphertext, "pii", aadStruct);
        var strEnv2 = versionedProtector.ProtectString("Versioned-Secret-Span", "pii", aadSpan).Value;
        _ = versionedProtector.UnprotectString(strEnv2.Ciphertext, "pii", aadSpan);
        var strEnv3 = versionedProtector.ProtectString("Versioned-Secret-Ctx", "pii", aadCtx).Value;
        _ = versionedProtector.UnprotectString(strEnv3.Ciphertext, "pii", aadCtx);

        var binEnv1 = versionedProtector.ProtectToBytes(rawPlaintext, "pii", aadStruct).Value;
        _ = versionedProtector.UnprotectFromBytes(binEnv1, "pii", aadStruct);
        var binEnv2 = versionedProtector.ProtectToBytes(rawPlaintext, "pii", aadSpan).Value;
        _ = versionedProtector.UnprotectFromBytes(binEnv2, "pii", aadSpan);
        var binEnv3 = versionedProtector.ProtectToBytes(rawPlaintext, "pii", aadCtx).Value;
        _ = versionedProtector.UnprotectFromBytes(binEnv3, "pii", aadCtx);

        var strBin1 = versionedProtector.ProtectStringToBytes("BinStr-Struct", "pii", aadStruct).Value;
        _ = versionedProtector.UnprotectStringFromBytes(strBin1, "pii", aadStruct);
        var strBin2 = versionedProtector.ProtectStringToBytes("BinStr-Span", "pii", aadSpan).Value;
        _ = versionedProtector.UnprotectStringFromBytes(strBin2, "pii", aadSpan);
        var strBin3 = versionedProtector.ProtectStringToBytes("BinStr-Ctx", "pii", aadCtx).Value;
        _ = versionedProtector.UnprotectStringFromBytes(strBin3, "pii", aadCtx);

        using (var secBuf1 = versionedProtector.UnprotectToSecretBuffer(env1.Ciphertext, "pii", aadStruct).Value)
        using (var secBuf2 = versionedProtector.UnprotectToSecretBuffer(envSpan.Ciphertext, "pii", aadSpan).Value)
        using (var secBuf3 = versionedProtector.UnprotectToSecretBuffer(strEnv3.Ciphertext, "pii", aadCtx).Value)
        {
            Console.WriteLine($"  -> UnprotectToSecretBuffer overloads verified ({secBuf1.Length}/{secBuf2.Length}/{secBuf3.Length} bytes scrubbed)");
        }

        versionedProtector.RotateMasterKey(2, v2Master, purgeRetiredKeys: false);
        versionedProtector.SetMinimumDecryptionKeyVersion(2);
        var antiRollbackCheck = versionedProtector.Unprotect(env1.Ciphertext, "pii", aadStruct);
        Console.WriteLine($"  -> RotateMasterKey(v2) + SetMinimumDecryptionKeyVersion(2): Anti-rollback rejected v1 = {antiRollbackCheck.IsFailure}");

        // 5. AuthenticatedContext factories, Memory-Safe Buffers, and Native AOT JSON
        Console.WriteLine("\n[5] AuthenticatedContext, SecretBuffer, Native AOT JsonSerializerContext & NullByteSanitizingStringJsonConverter:");
        var ctxSegments = AuthenticatedContext.FromSegments("app", "tenant-42", "resource-9");
        var ctxUser = AuthenticatedContext.ForUserSecret("vault", "totp", "usr-101");
        var ctxTenant = AuthenticatedContext.ForTenantSecret("vault", "webhook", "tenant-42", "company-7");
        var ctxRawBytes = AuthenticatedContext.FromBytes("custom-aad-bytes"u8);
        var fpBytes = Fingerprint.FromBytes("fingerprint-material"u8);
        var fpUtf8 = Fingerprint.FromUtf8String("fingerprint-material");
        Console.WriteLine($"  -> AuthenticatedContext factories: Segments={ctxSegments.Span.Length}b, User={ctxUser.Span.Length}b, Tenant={ctxTenant.Span.Length}b, Bytes={ctxRawBytes.Span.Length}b, FingerprintEqual={fpBytes == fpUtf8}");

        using (var buf = SecretBuffer.CreateRandom(32))
        {
            var writableSpan = buf.GetWritableSpan();
            writableSpan[0] ^= 0x5A;
            Console.WriteLine($"  -> SecretBuffer scrubbed capacity: {buf.Length} bytes, FixedTimeEquals={buf.FixedTimeEquals(buf.Span)}");
        }

        var utf8Chars = ("UserInput-" + CryptographicRandom.Shared.GetHexString(6)).AsSpan();
        using (var utf8Buf = SecretBuffer.FromUtf8(utf8Chars))
        {
            Console.WriteLine($"  -> SecretBuffer.FromUtf8: {utf8Buf.Length} bytes, IsDisposed={utf8Buf.IsDisposed}");
        }

        var safeStrA = new TimingSafeString(candidateStrong);
        var safeStrB = new TimingSafeString(candidateStrong);
        Console.WriteLine($"  -> TimingSafeString constant-time equals: {safeStrA.Equals(safeStrB)} (Length={safeStrA.Length})");

        // Native AOT JSON Serialization via SecurityShowcaseJsonContext + NullByteSanitizingStringJsonConverter
        var aotCfg = ShowcaseConfig.Create(
            ("Attr:Plane", "plane"),
            ("Attr:Aal", "aal"),
            ("Sanitize:Field", "cleanField"));
        var aotAttrs = new Dictionary<string, string>();
        aotAttrs.TryAdd(ShowcaseConfig.Get(aotCfg, "Attr:Plane"), planeWire);
        aotAttrs.TryAdd(ShowcaseConfig.Get(aotCfg, "Attr:Aal"), aalWire);

        var auditRecord = new SecurityShowcaseAuditRecord(
            OperationId: Guid.CreateVersion7().ToString("N"),
            TenantId: "tenant-42",
            KeyIdentifierValue: parsedIdentifier.Value,
            SecretVersion: env1.KeyVersion,
            SecretEnvelope: env1,
            ImageMetadata: new InspectedImageMetadata("image/png", 1, 1, 68, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            RecordedAtUtc: DateTimeOffset.UtcNow,
            Attributes: aotAttrs);

        var aotJson = JsonSerializer.Serialize(auditRecord, SecurityShowcaseJsonContext.Default.SecurityShowcaseAuditRecord);
        var roundTripped = JsonSerializer.Deserialize(aotJson, SecurityShowcaseJsonContext.Default.SecurityShowcaseAuditRecord);
        Console.WriteLine($"  -> Native AOT JsonSerializerContext round-trip: Bytes={aotJson.Length}, OpIdMatch={roundTripped?.OperationId == auditRecord.OperationId}");

        var nullByteOpts = new JsonSerializerOptions
        {
            TypeInfoResolver = SecurityShowcaseJsonContext.Default,
            Converters = { new NullByteSanitizingStringJsonConverter(NullByteHandling.Strip) },
        };
        var dictPayload = new Dictionary<string, string>();
        var sanitizeFieldName = ShowcaseConfig.Get(aotCfg, "Sanitize:Field");
        dictPayload.TryAdd(sanitizeFieldName, "clean\0Value");
        var sanitizedJson = JsonSerializer.Serialize(dictPayload, nullByteOpts);
        var sanitizedDict = JsonSerializer.Deserialize<Dictionary<string, string>>(sanitizedJson, nullByteOpts);
        Console.WriteLine($"  -> NullByteSanitizingStringJsonConverter (Strip): CleanValue='{sanitizedDict?[sanitizeFieldName]}'");

        // 6. Extended SecurityError catalog & Domain Primitives
        Console.WriteLine("\n[6] SecurityError Extended Catalog & CryptographicKey/ApiKey Primitives:");
        var errVer = SecurityError.KeyVersionMismatch(2, 1);
        var errIpRej = SecurityError.ClientIpRejected("Malformed X-Forwarded-For header.");
        var errIpDeny = SecurityError.ClientIpNotAllowed("Source IP outside tenant allowlist.");
        Console.WriteLine($"  -> Errors: {errVer.Description} | {errIpRej.Description} | {errIpDeny.Description}");

        long nextEpoch = CryptographicKey.BumpInvalidationEpoch();
        var ipScopedKey = new ApiKey(
            ApiKeyId.New(),
            "tenant-42",
            "IP-Restricted Connector",
            "ek_live_abcd",
            CryptographicRandom.Shared.GetHexString(32),
            DateTimeOffset.UtcNow)
        {
            AllowedCidrs = ["203.0.113.10/32"],
        };
        Console.WriteLine($"  -> CryptographicKey.BumpInvalidationEpoch()={nextEpoch}, ApiKey.IsClientIpAllowed(203.0.113.10)={ipScopedKey.IsClientIpAllowed(IPAddress.Parse("203.0.113.10"))}");

        await DemonstrateCsprngAndDiAsync();
    }

    private static async Task DemonstrateCsprngAndDiAsync()
    {
        Console.WriteLine("\n[7] CSPRNG, ISecretProtector AAD & Granular DI Registration:");
        var csprng = CryptographicRandom.Shared;
        Span<byte> fillTarget = stackalloc byte[16];
        csprng.Fill(fillTarget);
        int bounded = csprng.GetInt32(1, 101);
        byte[] rndBytes = csprng.GetBytes(32);
        string urlSafe = csprng.GetUrlSafeString(32);
        string hexStr = csprng.GetHexString(16);
        Console.WriteLine($"  -> CSPRNG: Int={bounded}, Bytes={rndBytes.Length}b, UrlSafe={urlSafe.Length}c, Hex={hexStr.Length}c");

        var comparer = ConstantTimeComparer.Shared;
        byte[] b1 = [0x01, 0x02, 0x03, 0x04];
        byte[] b2 = [0x01, 0x02, 0x03, 0x04];
        Console.WriteLine($"  -> ConstantTimeComparer.FixedTimeEquals: {comparer.FixedTimeEquals(b1, b2)}");

        var selectiveServices = new ServiceCollection();
        selectiveServices.AddPasswordSecurity(iterations: 210_000);
        selectiveServices.AddTokenSecurity();
        await using var selectiveProvider = selectiveServices.BuildServiceProvider();

        var simpleHasher = selectiveProvider.GetRequiredService<ISimplePasswordHasher>();
        var runtimeInput = "SimpleDemo!" + csprng.GetUrlSafeString(12);
        var storedFormat = simpleHasher.Hash(runtimeInput);
        bool simpleVerified = simpleHasher.Verify(runtimeInput, storedFormat);
        bool simpleNeedsRehash = simpleHasher.NeedsRehash(storedFormat);
        Console.WriteLine($"  -> ISimplePasswordHasher: Verify={simpleVerified}, NeedsRehash={simpleNeedsRehash}");

        var sharedOpaque = OpaqueTokenGenerator.Shared.GenerateToken(32);
        Console.WriteLine($"  -> OpaqueTokenGenerator.Shared: {new Redacted<OpaqueToken>(sharedOpaque)}, Numeric={new Redacted<string>(OpaqueTokenGenerator.Shared.GenerateNumericCode(8))}");

        var aadServices = new ServiceCollection();
        aadServices.AddEricksonLopezSecurity();
        await using var aadProvider = aadServices.BuildServiceProvider();
        var aadLifecycle = aadProvider.GetRequiredService<IKeyLifecycleManager>();
        var aadProtector = aadProvider.GetRequiredService<ISecretProtector>();

        using var seeded = (await aadLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        var expectedAad = AuthenticatedContext.ForTenant("tenant-42");
        var tenantPayloadBytes = Encoding.UTF8.GetBytes("Tenant-Bound-Data-" + csprng.GetHexString(4));
        var enc = await aadProtector.ProtectAsync(tenantPayloadBytes, KeyPurpose.SecretProtection, expectedAad);
        var dec = await aadProtector.UnprotectAsync(enc.Value, expectedAad);
        var syncPayloadBytes = Encoding.UTF8.GetBytes("Sync-Data-" + csprng.GetHexString(4));
        var syncEnc = aadProtector.Protect(syncPayloadBytes, KeyPurpose.SecretProtection, expectedAad);
        var syncDec = aadProtector.Unprotect(syncEnc.Value, expectedAad);
        Console.WriteLine($"  -> ISecretProtector AAD: AsyncOk={dec.IsSuccess}, SyncOk={syncDec.IsSuccess}");

        using var timed = (await aadLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "ECDSA-P256", TimeSpan.FromDays(30))).Value;
        using var rotated = (await aadLifecycle.RotateKeyAsync(KeyPurpose.Signing, TimeSpan.FromDays(30))).Value;
        Console.WriteLine($"  -> KeyLifecycleManager: Key={new Redacted<string>(timed.Metadata.KeyId.Value)}, RotatedVersion={rotated.Metadata.Version}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
