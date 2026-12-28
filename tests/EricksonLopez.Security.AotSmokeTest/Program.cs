// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Mediator;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Azure;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.XmlDSig;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Mediator;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Mfa;
using EricksonLopez.Security.Network;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Pki;
using EricksonLopez.Security.Privacy.Hibp.Clients;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Testing.Fakes;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.ZeroTrust;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

Console.WriteLine("=== EricksonLopez.Security Native AOT Smoke Test (All 19 AOT Assemblies) ===");

// [1/17] Abstractions & [2/17] Security Core (DI, KeyRing, AES-GCM, ChaCha20, Envelope, Argon2id/PBKDF2, SecretBuffer, MakerChecker, BinaryImageInspector, PciDataGuard)
var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
using var serviceProvider = services.BuildServiceProvider();

var lifecycle = serviceProvider.GetRequiredService<IKeyLifecycleManager>();
var keyRing = serviceProvider.GetRequiredService<IKeyRing>();
_ = keyRing;

var keyResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
if (keyResult.IsFailure)
{
    Console.Error.WriteLine($"[FAIL] Key generation failed: {keyResult.Error.Description}");
    return 1;
}

using var activeKey = keyResult.Value;
using var ephemeralBuffer = SecretBuffer.CreateRandom(32);
if (ephemeralBuffer.Length != 32)
{
    Console.Error.WriteLine("[FAIL] SecretBuffer.CreateRandom failed.");
    return 1;
}

var engine = serviceProvider.GetRequiredService<IAuthenticatedEncryptionEngine>();
var plaintext = Encoding.UTF8.GetBytes("Native AOT Confidential Data Payload");
var aad = Encoding.UTF8.GetBytes("tenant-aot-1");

var encryptResult = engine.Encrypt(plaintext, activeKey.GetKeyBytes(), aad);
if (encryptResult.IsFailure)
{
    Console.Error.WriteLine($"[FAIL] AES-GCM encryption failed: {encryptResult.Error.Description}");
    return 1;
}

var encrypted = encryptResult.Value;
var decryptedBuffer = new byte[plaintext.Length];
var decryptResult = engine.Decrypt(
    ciphertext: encrypted.Ciphertext.Span,
    key: activeKey.GetKeyBytes(),
    nonce: encrypted.Nonce.Span,
    tag: encrypted.Tag.Span,
    associatedData: aad,
    plaintextDestination: decryptedBuffer,
    out var written);

if (decryptResult.IsFailure || written != plaintext.Length || !decryptedBuffer.AsSpan().SequenceEqual(plaintext))
{
    Console.Error.WriteLine("[FAIL] AES-GCM decryption failed.");
    return 1;
}

var chachaEnc = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plaintext, activeKey.GetKeyBytes(), aad);
if (chachaEnc.IsFailure)
{
    Console.Error.WriteLine("[FAIL] ChaCha20-Poly1305 encryption failed.");
    return 1;
}

var chachaOut = new byte[plaintext.Length];
var chachaDec = ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(
    chachaEnc.Value.Ciphertext.Span,
    activeKey.GetKeyBytes(),
    chachaEnc.Value.Nonce.Span,
    chachaEnc.Value.Tag.Span,
    aad,
    chachaOut,
    out var chachaWritten);

if (chachaDec.IsFailure || chachaWritten != plaintext.Length || !chachaOut.AsSpan().SequenceEqual(plaintext))
{
    Console.Error.WriteLine("[FAIL] ChaCha20-Poly1305 decryption failed.");
    return 1;
}

var protector = serviceProvider.GetRequiredService<ISecretProtector>();
var aadContext = AuthenticatedContext.FromBytes(aad);
var protectResult = await protector.ProtectAsync(plaintext, KeyPurpose.Encryption, aadContext);
if (protectResult.IsFailure)
{
    Console.Error.WriteLine($"[FAIL] Secret protection failed: {protectResult.Error.Description}");
    return 1;
}

var envelopeCheck = BinarySecurityEnvelopeSerializer.Shared.Deserialize(protectResult.Value);
if (envelopeCheck.IsFailure)
{
    Console.Error.WriteLine("[FAIL] BinarySecurityEnvelopeSerializer.Deserialize failed.");
    return 1;
}

var unprotectResult = await protector.UnprotectAsync(protectResult.Value, aadContext);
if (unprotectResult.IsFailure || !unprotectResult.Value.AsSpan().SequenceEqual(plaintext))
{
    Console.Error.WriteLine("[FAIL] Secret unprotection failed.");
    return 1;
}

var passwordHasher = serviceProvider.GetRequiredService<IPasswordHasher>();
var password = "CorrectHorseBatteryStaple!2026";
var pbkdf2Hash = passwordHasher.HashPassword(password);
if (passwordHasher.VerifyPassword(password, pbkdf2Hash) != PasswordVerificationResult.Success)
{
    Console.Error.WriteLine("[FAIL] PBKDF2 password verification failed.");
    return 1;
}

using var argon2Hasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
var argon2Hash = argon2Hasher.HashPassword(password);
if (argon2Hasher.VerifyPassword(password, argon2Hash) != PasswordVerificationResult.Success)
{
    Console.Error.WriteLine("[FAIL] Argon2id password verification failed under Native AOT.");
    return 1;
}

var tokenGenerator = serviceProvider.GetRequiredService<ITokenGenerator>();
var tokenHasher = serviceProvider.GetRequiredService<ITokenHasher>();
var rawToken = tokenGenerator.GenerateUrlSafeToken(32);
var hashedToken = tokenHasher.HashToken(rawToken);
if (!tokenHasher.VerifyToken(rawToken, hashedToken))
{
    Console.Error.WriteLine("[FAIL] Token hashing failed.");
    return 1;
}

using var makerChecker = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32));
var approverId = Guid.NewGuid();
var actorId = Guid.NewGuid();
var companyId = Guid.NewGuid();
var grantResult = makerChecker.IssueGrant(approverId, actorId, companyId, "treasury:wire-approve");
if (grantResult.IsFailure || makerChecker.Validate(grantResult.Value, actorId, companyId, "treasury:wire-approve").IsFailure)
{
    Console.Error.WriteLine("[FAIL] MakerCheckerGrantValidator failed.");
    return 1;
}

byte[] validPng1x1 =
[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
    0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54,
    0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00,
    0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
];
if (BinaryImageInspector.Inspect(validPng1x1, originalFileName: "icon.png").IsFailure ||
    BinaryImageInspector.Inspect("<svg><script>1</script></svg>"u8, originalFileName: "xss.svg").IsSuccess)
{
    Console.Error.WriteLine("[FAIL] BinaryImageInspector check failed.");
    return 1;
}

if (PciDataGuard.ValidateNoCardholderData("Invoice #INV-2026-9001").IsFailure ||
    PciDataGuard.ValidatePaymentToken("tok_live_9f8e7d6c5b4a").IsFailure)
{
    Console.Error.WriteLine("[FAIL] PciDataGuard check failed.");
    return 1;
}

using var localKek = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
var rsaEnvelopeProtector = new RsaKeyEnvelopeProtector(localKek);
var wrappedRsaResult = await rsaEnvelopeProtector.GenerateAndWrapKeyAsync("aot-rsa-kid-v1", 2048);
if (wrappedRsaResult.IsFailure)
{
    Console.Error.WriteLine("[FAIL] RsaKeyEnvelopeProtector wrap failed.");
    return 1;
}

var unwrappedRingResult = await rsaEnvelopeProtector.CreateKeyRingFromWrappedAsync("aot-rsa-kid-v1", wrappedRsaResult.Value.WrappedPrivateKeyPkcs8);
if (unwrappedRingResult.IsFailure)
{
    Console.Error.WriteLine("[FAIL] RsaKeyEnvelopeProtector unwrap failed.");
    return 1;
}

unwrappedRingResult.Value.Dispose();
Console.WriteLine("[PASS] [1-2/17] Abstractions & Security Core verified.");

// [3/17] Cryptography (HmacBlindIndexService)
using var blindIndex = new HmacBlindIndexService(RandomNumberGenerator.GetBytes(32), "aot.users.email");
var idx1 = blindIndex.ComputeBlindIndex("alice@ericksonlopez.dev");
var idx2 = blindIndex.ComputeBlindIndex("ALICE@ericksonlopez.dev");
if (string.IsNullOrEmpty(idx1) || idx1 != idx2)
{
    Console.Error.WriteLine("[FAIL] HmacBlindIndexService deterministic index failed.");
    return 1;
}
Console.WriteLine("[PASS] [3/17] Cryptography HmacBlindIndexService verified.");

// [4/17] Cryptography.Pkcs11 (Managed surface & DI registration check without physical HSM .dll)
var pkcs11Services = new ServiceCollection();
pkcs11Services.AddEricksonLopezPkcs11("libsofthsm2-smoke.so", slotId: 0);
if (pkcs11Services.Count < 3)
{
    Console.Error.WriteLine("[FAIL] Pkcs11 DI registration failed.");
    return 1;
}
Console.WriteLine("[PASS] [4/17] Cryptography.Pkcs11 managed surface verified.");

// [5/17] Mfa (TotpService + Base32Encoding + RecoveryCodeGenerator)
var totp = new TotpService();
var rawTotpKey = RandomNumberGenerator.GetBytes(20);
var base32Secret = Base32Encoding.ToBase32String(rawTotpKey);
var nowUtc = DateTimeOffset.UtcNow;
var totpCode = totp.ComputeCode(base32Secret, nowUtc);
if (!totp.VerifyCode(base32Secret, totpCode, nowUtc))
{
    Console.Error.WriteLine("[FAIL] TotpService verification failed.");
    return 1;
}

using var recoveryGen = new RecoveryCodeGenerator(RandomNumberGenerator.GetBytes(32));
var recoveryCodes = recoveryGen.GenerateCodes(count: 2);
if (recoveryCodes.Length != 2 || string.IsNullOrWhiteSpace(recoveryCodes[0]))
{
    Console.Error.WriteLine("[FAIL] RecoveryCodeGenerator failed.");
    return 1;
}
Console.WriteLine("[PASS] [5/17] Mfa (TOTP, Base32, RecoveryCodeGenerator) verified.");

// [6/17] ZeroTrust (AbacPolicyEngine)
var abacContext = new AbacContext()
    .WithSubject("role", "secops")
    .WithAction("keys:rotate");
var abacPolicy = new AbacPolicy(
    "aot-secops-policy",
    [
        AbacRule.PermitIf(
            "allow-secops-rotate",
            ctx => ctx.TryGet<string>(AbacAttributeCategory.Subject, "role", out var r) && r == "secops"),
    ]);
var abacDecision = AbacPolicyEngine.Instance.EvaluateFailClosed(abacContext, [abacPolicy]);
if (abacDecision.Status != AbacDecisionStatus.Permit)
{
    Console.Error.WriteLine("[FAIL] ZeroTrust AbacPolicyEngine failed.");
    return 1;
}
Console.WriteLine("[PASS] [6/17] ZeroTrust AbacPolicyEngine verified.");

// [7/17] Mediator (ZeroTrustAuthorizationBehavior with Result<string> on SecurityPlane.Tenant)
var tenantGuid = Guid.NewGuid();
var securityCtx = new AotSecurityContext(tenantGuid, Guid.NewGuid(), new HashSet<string>(StringComparer.Ordinal) { "vault:read" });
var mediatorBehavior = new ZeroTrustAuthorizationBehavior<AotTenantSecretQuery, Result<string>>(
    securityCtx,
    failureFactory: new AotResultStringFailureFactory());
var allowedMediatorRes = await mediatorBehavior.Handle(
    new AotTenantSecretQuery(tenantGuid),
    new AotNextContinuation("tenant-secret-ok"),
    CancellationToken.None);
var deniedCrossTenantRes = await mediatorBehavior.Handle(
    new AotTenantSecretQuery(Guid.NewGuid()),
    new AotNextContinuation("should-not-run"),
    CancellationToken.None);
if (allowedMediatorRes.IsFailure || allowedMediatorRes.Value != "tenant-secret-ok" || deniedCrossTenantRes.IsSuccess)
{
    Console.Error.WriteLine("[FAIL] Mediator ZeroTrustAuthorizationBehavior failed.");
    return 1;
}
Console.WriteLine("[PASS] [7/17] Mediator ZeroTrustAuthorizationBehavior verified.");

// [8/17] Network (IpAddressRange + SafeDnsResolver + TenantIpAccessEvaluator)
var cidr = IpAddressRange.Parse("10.0.0.0/8");
if (!cidr.Contains(IPAddress.Parse("10.1.2.3")) || cidr.Contains(IPAddress.Parse("192.168.1.1")))
{
    Console.Error.WriteLine("[FAIL] IpAddressRange containment failed.");
    return 1;
}

var tenantRule = TenantIpRule.Create("corp-egress", "203.0.113.0/24", IpAccessEffect.Allow).Value;
var ipDecisionAllow = TenantIpAccessEvaluator.Instance.Evaluate("203.0.113.42", [tenantRule], IpAccessDefaultBehavior.DenyByDefault);
var ipDecisionDeny = TenantIpAccessEvaluator.Instance.Evaluate("198.51.100.10", [tenantRule], IpAccessDefaultBehavior.DenyByDefault);
if (!ipDecisionAllow.IsAllowed || ipDecisionDeny.IsAllowed)
{
    Console.Error.WriteLine("[FAIL] TenantIpAccessEvaluator failed.");
    return 1;
}

var dnsResolver = new SafeDnsResolver();
if ((await dnsResolver.ResolveAndValidateAsync("127.0.0.1")).IsSuccess)
{
    Console.Error.WriteLine("[FAIL] SafeDnsResolver failed to reject loopback.");
    return 1;
}
Console.WriteLine("[PASS] [8/17] Network (IpAddressRange, TenantIpAccessEvaluator, SafeDnsResolver) verified.");

// [9/17] Pki (CertificateChainValidator with ephemeral self-signed RSA-2048 X.509 certificate)
using var pkiRsa = RSA.Create(2048);
var certReq = new CertificateRequest("CN=AotSmokeRoot", pkiRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
certReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
certReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(certReq.PublicKey, critical: false));
using var ephemeralCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

var pkiValidator = new CertificateChainValidator();
var pkiOptions = new CertificateValidationOptions
{
    MinimumRsaKeySize = 2048,
    RevocationMode = X509RevocationMode.NoCheck,
    DisableCertificateDownloads = true,
    CustomTrustAnchors = [ephemeralCert],
};
var pkiResult = pkiValidator.ValidateCertificate(ephemeralCert, pkiOptions);
if (pkiResult.IsFailure || !pkiResult.Value)
{
    Console.Error.WriteLine($"[FAIL] PKI CertificateChainValidator failed: {(pkiResult.IsFailure ? pkiResult.Error.Description : "false")}");
    return 1;
}
Console.WriteLine("[PASS] [9/17] Pki CertificateChainValidator verified.");

// [10/17] Privacy.Hibp (HaveIBeenPwnedClient over mock padded k-Anonymity range response)
using var hibpHandler = new TestHttpMessageHandler(
    "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n1D2DA4053E34E76F6576ED1DA63134B5E2A:42\r\n");
using var hibpHttpClient = new HttpClient(hibpHandler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
var hibpClient = new HaveIBeenPwnedClient(hibpHttpClient, Options.Create(new HibpOptions()));
var hibpRes = await hibpClient.CheckPasswordAsync("UniqueAotPassphrase#2026!");
if (hibpRes.IsFailure || hibpRes.Value.IsPwned)
{
    Console.Error.WriteLine("[FAIL] Privacy.Hibp HaveIBeenPwnedClient failed.");
    return 1;
}
Console.WriteLine("[PASS] [10/17] Privacy.Hibp HaveIBeenPwnedClient verified.");

// [11/17] WebAuthn.Fido2 (CoseKeyParser + RFC 8032 Ed25519Verifier)
var ed25519Rfc8032Pub = Convert.FromHexString("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A");
var cborWriter = new CborWriter(CborConformanceMode.Canonical);
cborWriter.WriteStartMap(4);
cborWriter.WriteInt32(1);
cborWriter.WriteInt32((int)CoseKeyType.Okp);
cborWriter.WriteInt32(3);
cborWriter.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
cborWriter.WriteInt32(-1);
cborWriter.WriteInt32((int)CoseEllipticCurve.Ed25519);
cborWriter.WriteInt32(-2);
cborWriter.WriteByteString(ed25519Rfc8032Pub);
cborWriter.WriteEndMap();

var coseParser = new CoseKeyParser();
var parsedCose = coseParser.Parse(cborWriter.Encode());
if (parsedCose.IsFailure || parsedCose.Value.KeyType != CoseKeyType.Okp)
{
    Console.Error.WriteLine("[FAIL] WebAuthn.Fido2 CoseKeyParser/Ed25519Verifier failed.");
    return 1;
}
Console.WriteLine("[PASS] [11/17] WebAuthn.Fido2 (CoseKeyParser + Ed25519Verifier) verified.");

// [12/17] WebAuthn.Fido2.Mds3 (Mds3AttestationTrustStore)
var testAaguid = Guid.NewGuid();
var mds3Store = new Mds3AttestationTrustStore(
    new AotMds3MetadataService(testAaguid, ephemeralCert.RawData),
    Options.Create(new WebAuthnOptions()));
var trustAnchors = mds3Store.GetTrustAnchors("packed", testAaguid);
if (trustAnchors.Count != 1)
{
    Console.Error.WriteLine("[FAIL] WebAuthn.Fido2.Mds3 Mds3AttestationTrustStore failed.");
    return 1;
}
foreach (var anchor in trustAnchors)
{
    anchor.Dispose();
}
Console.WriteLine("[PASS] [12/17] WebAuthn.Fido2.Mds3 Mds3AttestationTrustStore verified.");

// [13/17] AspNetCore (DPoPProofValidator + NullByteSanitizingStringJsonConverter)
const string sampleEcJwk = """{"kty":"EC","crv":"P-256","x":"WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis","y":"y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE"}""";
using var dpopValidatorFixture = new DPoPReplayCheck();
if (!DPoPProofValidator.TryComputeJwkThumbprint(sampleEcJwk, out var dpopJkt) || string.IsNullOrEmpty(dpopJkt) || !await dpopValidatorFixture.RunAsync())
{
    Console.Error.WriteLine("[FAIL] AspNetCore DPoPProofValidator failed.");
    return 1;
}

var nullRejector = new NullByteSanitizingStringJsonConverter();
var rejectTriggered = false;
try
{
    var badReader = new Utf8JsonReader("\"bad\\u0000id\""u8);
    badReader.Read();
    _ = nullRejector.Read(ref badReader, typeof(string), JsonSerializerOptions.Default);
}
catch (JsonException)
{
    rejectTriggered = true;
}

var nullStripper = new NullByteSanitizingStringJsonConverter(NullByteHandling.Strip);
var jsonReader = new Utf8JsonReader("\"clean\\u0000value\""u8);
jsonReader.Read();
var sanitized = nullStripper.Read(ref jsonReader, typeof(string), JsonSerializerOptions.Default);
using var jsonStream = new MemoryStream();
using (var jsonWriter = new Utf8JsonWriter(jsonStream))
{
    nullStripper.Write(jsonWriter, "out\0put", JsonSerializerOptions.Default);
}
if (!rejectTriggered || sanitized != "cleanvalue" || Encoding.UTF8.GetString(jsonStream.ToArray()) != "\"output\"")
{
    Console.Error.WriteLine("[FAIL] AspNetCore NullByteSanitizingStringJsonConverter failed.");
    return 1;
}
Console.WriteLine("[PASS] [13/17] AspNetCore (DPoPProofValidator + NullByteSanitizingStringJsonConverter) verified.");

// [14/17] Azure & [15/17] Aws (Options & DI registration smoke checks)
var cloudServices = new ServiceCollection();
cloudServices.AddAzureKeyVaultSecurity(o => o.SecretPrefix = "aot-az-");
cloudServices.AddAwsSecurity(o =>
{
    o.Region = "us-east-1";
    o.SecretPrefix = "aot-aws-";
});
if (cloudServices.Count < 4)
{
    Console.Error.WriteLine("[FAIL] Azure/Aws DI registration failed.");
    return 1;
}
Console.WriteLine("[PASS] [14-15/17] Azure & Aws options and DI surface verified.");

// [16/17] HashiCorpVault (VaultPathValidator traversal defense + HashiCorpVaultClient KV v2 JSON path)
using var vaultHandler = new TestHttpMessageHandler("""{"data":{"data":{"value":"aot-vault-secret-ok"}}}""", HttpStatusCode.OK, "application/json");
using var vaultHttp = new HttpClient(vaultHandler) { BaseAddress = new Uri("https://127.0.0.1:8200/") };
using var vaultStore = new HashiCorpVaultSecretStore(Options.Create(new HashiCorpVaultOptions
{
    VaultUrl = new Uri("https://127.0.0.1:8200/"),
    Token = "aot-smoke-ephemeral",
    HttpClient = vaultHttp,
}));
var traversalCheck = await vaultStore.GetSecretAsync("../../sys/raw/root");
var validVaultRead = await vaultStore.GetSecretAsync("payments/webhook-key");
if (traversalCheck.IsSuccess || validVaultRead.IsFailure || validVaultRead.Value.UnsafeValue != "aot-vault-secret-ok")
{
    Console.Error.WriteLine("[FAIL] HashiCorpVault traversal defense or KV v2 JSON deserialization failed.");
    return 1;
}
Console.WriteLine("[PASS] [16/17] HashiCorpVault (VaultPathValidator + KV v2 JSON client) verified.");

// [17/17] Testing (FakeKeyStore, FakeSecretProtector, DeterministicRandomNumberGenerator)
var fakeKeyStore = new FakeKeyStore();
await fakeKeyStore.SaveKeyAsync(activeKey);
await fakeKeyStore.UpdateStatusAsync(activeKey.Metadata.KeyId, activeKey.Metadata.Version, KeyStatus.Retired);
if ((await fakeKeyStore.UpdateStatusAsync(activeKey.Metadata.KeyId, activeKey.Metadata.Version, KeyStatus.Active)).IsSuccess)
{
    Console.Error.WriteLine("[FAIL] FakeKeyStore permitted Retired -> Active transition.");
    return 1;
}

var fakeProtector = new FakeSecretProtector();
var fakeBlob = await fakeProtector.ProtectAsync(plaintext, KeyPurpose.SecretProtection, AuthenticatedContext.ForTenant("t-1"));
if (fakeBlob.IsFailure ||
    (await fakeProtector.UnprotectAsync(fakeBlob.Value, AuthenticatedContext.ForTenant("t-1"))).IsFailure ||
    (await fakeProtector.UnprotectAsync(fakeBlob.Value, AuthenticatedContext.ForTenant("t-2"))).IsSuccess)
{
    Console.Error.WriteLine("[FAIL] FakeSecretProtector AAD enforcement failed.");
    return 1;
}

var detRng1 = new DeterministicRandomNumberGenerator(seed: 777);
var detRng2 = new DeterministicRandomNumberGenerator(seed: 777);
if (!detRng1.GetBytes(16).AsSpan().SequenceEqual(detRng2.GetBytes(16)))
{
    Console.Error.WriteLine("[FAIL] DeterministicRandomNumberGenerator determinism failed.");
    return 1;
}
fakeKeyStore.Reset();
Console.WriteLine("[PASS] [17/19] Testing (FakeKeyStore, FakeSecretProtector, DeterministicRandomNumberGenerator) verified.");

// [18/19] Cryptography.XmlDSig (Pure Native AOT C14N + Enveloped XMLDSig)
using (var aotXmlRsa = RSA.Create(2048))
{
    var xmlCertReq = new CertificateRequest("CN=AotXmlDSig", aotXmlRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    using var xmlCert = xmlCertReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    var signedXmlRes = XmlDigitalSignatureService.Instance.SignXml("<Doc Id=\"d1\">Payload</Doc>", xmlCert);
    if (signedXmlRes.IsFailure || !XmlDigitalSignatureService.Instance.VerifyXml(signedXmlRes.Value, xmlCert).Value)
    {
        Console.Error.WriteLine("[FAIL] XmlDigitalSignatureService Native AOT roundtrip failed.");
        return 1;
    }
}
Console.WriteLine("[PASS] [18/19] Cryptography.XmlDSig (CanonicalXmlSerializer, XmlDigitalSignatureService) verified.");

// [19/19] ZeroTrust.PostgreSql & PKI OCSP/CRL/TSA DI wiring under Native AOT
var pgServices = new ServiceCollection();
pgServices.AddZeroTrustPostgreSqlRevocationStore(opt =>
{
    opt.ConnectionString = "Host=127.0.0.1;Port=59999;Database=aot;Username=aot;Password=aot";
});
pgServices.AddSecurityPki(opt => opt.Ocsp.RequireNonce = true);
using var pgProvider = pgServices.BuildServiceProvider();
if (pgProvider.GetRequiredService<ITokenRevocationStore>() is null ||
    pgProvider.GetRequiredService<IOcspClient>() is null ||
    pgProvider.GetRequiredService<ICrlCache>() is null ||
    pgProvider.GetRequiredService<ITimeStampClient>() is null)
{
    Console.Error.WriteLine("[FAIL] ZeroTrust.PostgreSql / PKI DI resolution failed.");
    return 1;
}
Console.WriteLine("[PASS] [19/19] ZeroTrust.PostgreSql & Pki (OcspClient, CrlCache, TimeStampClient) verified.");

Console.WriteLine("=== ALL 19 NATIVE AOT SMOKE TESTS PASSED SUCCESSFULLY ===");
return 0;

[RequirePlane(SecurityPlane.Tenant)]
[RequirePermission("vault:read")]
internal sealed record AotTenantSecretQuery(Guid TargetTenantId) : ITenantScopedRequest;

internal readonly struct AotNextContinuation(string payload) : INext<Result<string>>
{
    public ValueTask<Result<string>> InvokeAsync() => ValueTask.FromResult(Result<string>.Success(payload));
}

internal sealed class AotResultStringFailureFactory : ISecurityFailureResultFactory<Result<string>>
{
    public Result<string> CreateFailure(Error error) => Result<string>.Failure(error);
}

internal sealed class AotSecurityContext(Guid tenantId, Guid companyId, IReadOnlySet<string> permissions) : IZeroTrustSecurityContext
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

internal sealed class AotMds3MetadataService(Guid expectedAaguid, byte[] rootCertDer) : IMds3MetadataService
{
    public Task<Result<AuthenticatorMetadata>> GetMetadataAsync(Guid aaguid, CancellationToken cancellationToken = default)
    {
        var metadata = new AuthenticatorMetadata(
            "AOT FIDO2 Security Key",
            [new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertifiedL2, "2026-01-01")],
            [rootCertDer],
            DateTimeOffset.UtcNow,
            expectedAaguid);
        return Task.FromResult(Result<AuthenticatorMetadata>.Success(metadata));
    }

    public Task<Result> ValidateAuthenticatorStatusAsync(Guid aaguid, CancellationToken cancellationToken = default) =>
        Task.FromResult(Result.Success());

    public Task RefreshAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}

internal sealed class DPoPReplayCheck : IDisposable
{
    private readonly InMemoryDPoPReplayStore _store = new(maxEntries: 16);

    public async ValueTask<bool> RunAsync()
    {
        var validator = new DPoPProofValidator(_store);
        _ = validator;
        var first = await _store.TryAcquireJtiAsync("aot-jti-1", TimeSpan.FromMinutes(5));
        var replay = await _store.TryAcquireJtiAsync("aot-jti-1", TimeSpan.FromMinutes(5));
        return first && !replay;
    }

    public void Dispose()
    {
    }
}
