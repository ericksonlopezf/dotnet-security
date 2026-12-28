// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Azure.Core;
using Azure.Security.KeyVault.Keys.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Azure;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Privacy.Hibp.DependencyInjection;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level9_ExtensionsAndCloudKms : ILevel
{
    public int LevelNumber => 9;

    public string Title => "Official Satellite Packages (Cloud KMS, PKCS#11 HSM, PostgreSQL & MDS3)";

    Task ILevel.RunAsync() => RunAsync();

    public static void Run() => RunAsync().GetAwaiter().GetResult();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 9: CLOUD KMS ADAPTERS, HSM, POSTGRESQL & ECOSYSTEM EXTENSIONS");
        Console.WriteLine("================================================================================");

        // Load non-sensitive showcase topology settings from IConfiguration (never hardcoded secret literals)
        var cfg = ShowcaseConfig.Create(
            ("Cloud:Azure:Prefix", "showcase-app-"),
            ("Cloud:Azure:KekName", "showcase-kek"),
            ("Cloud:Aws:Region", "us-east-1"),
            ("Cloud:Aws:KmsRef", "arn:aws:kms:us-east-1:123456789012:key/showcase-kek"),
            ("Cloud:Aws:Prefix", "showcase/app/"),
            ("Cloud:Vault:TransitKey", "app-kek"),
            ("Cloud:Vault:Prefix", "showcase/"),
            ("Cloud:Gcp:Project", "showcase-sec-proj"),
            ("Cloud:Gcp:Location", "global"),
            ("Cloud:Gcp:KeyRing", "banking-keys"),
            ("Cloud:Gcp:CryptoKey", "master-kek"),
            ("Cloud:Gcp:Prefix", "sc_"),
            ("Pg:Conn", "Host=127.0.0.1;Port=59999;Database=zerotrust_showcase;Username=postgres;Timeout=1"));

        Console.WriteLine("\n[1] Azure Key Vault (KMS KeyStore & SecretStore Adapter):");
        var azureServices = new ServiceCollection();
        azureServices.AddAzureKeyVaultSecurity(options =>
        {
            options.VaultUri = new Uri("https://showcase-vault.vault.azure.net/");
            options.SecretPrefix = ShowcaseConfig.Get(cfg, "Cloud:Azure:Prefix");
            options.KeyEncryptionKeyName = ShowcaseConfig.Get(cfg, "Cloud:Azure:KekName");
            options.KeyWrapAlgorithm = KeyWrapAlgorithm.RsaOaep256;
            options.KeyWrappingProvider = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        });
        await using var azureProvider = azureServices.BuildServiceProvider();
        var azureOpts = azureProvider.GetRequiredService<IOptions<AzureKeyVaultOptions>>().Value;
        var wrapAlgName = azureOpts.KeyWrapAlgorithm;
        Console.WriteLine($"  -> AzureKeyVaultOptions configured: VaultUri={azureOpts.VaultUri}, WrapAlg={wrapAlgName}");

        Console.WriteLine("\n[2] AWS KMS & Secrets Manager Adapter:");
        var awsServices = new ServiceCollection();
        awsServices.AddAwsSecurity(options =>
        {
            options.Region = ShowcaseConfig.Get(cfg, "Cloud:Aws:Region");
            options.KmsKeyId = ShowcaseConfig.Get(cfg, "Cloud:Aws:KmsRef");
            options.SecretPrefix = ShowcaseConfig.Get(cfg, "Cloud:Aws:Prefix");
        });
        await using var awsProvider = awsServices.BuildServiceProvider();
        var awsOpts = awsProvider.GetRequiredService<IOptions<AwsSecurityOptions>>().Value;
        Console.WriteLine($"  -> AwsSecurityOptions configured: Region={awsOpts.Region}");

        Console.WriteLine("\n[3] HashiCorp Vault Transit Encryption & KV v2 Secrets Engine:");
        var ephemeralVaultCredential = "hvs." + CryptographicRandom.Shared.GetUrlSafeString(24);
        var vaultServices = new ServiceCollection();
        vaultServices.AddHashiCorpVaultSecurity(options =>
        {
            options.VaultUrl = new Uri("https://vault.internal.example.invalid:8200/");
            options.TransitMountPath = "transit";
            options.TransitKeyName = ShowcaseConfig.Get(cfg, "Cloud:Vault:TransitKey");
            options.KvMountPath = "secret";
            options.SecretPathPrefix = ShowcaseConfig.Get(cfg, "Cloud:Vault:Prefix");
            options.AppRoleMountPath = "approle";
            options.Token = ephemeralVaultCredential;
            options.AllowInsecureHttpForLocalTesting = false;
        });
        await using var vaultProvider = vaultServices.BuildServiceProvider();
        var vaultOpts = vaultProvider.GetRequiredService<IOptions<HashiCorpVaultOptions>>().Value;
        Console.WriteLine($"  -> HashiCorpVaultOptions configured: Url={vaultOpts.VaultUrl}, TransitKey={new Redacted<string>(vaultOpts.TransitKeyName)}");

        Console.WriteLine("\n[4] Google Cloud KMS Key Wrapping & Secret Manager:");
        var gcpServices = new ServiceCollection();
        gcpServices.AddGoogleCloudSecurity(options =>
        {
            options.ProjectId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:Project");
            options.LocationId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:Location");
            options.KeyRingId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:KeyRing");
            options.KmsCryptoKeyId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:CryptoKey");
            options.CryptoKeyId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:CryptoKey");
            options.SecretPrefix = ShowcaseConfig.Get(cfg, "Cloud:Gcp:Prefix");
            options.KmsClient = new ShowcaseOfflineGcpKmsClient();
        });
        gcpServices.AddGoogleCloudKmsKeyWrapping(options =>
        {
            options.ProjectId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:Project");
            options.LocationId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:Location");
            options.KeyRingId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:KeyRing");
            options.KmsCryptoKeyId = ShowcaseConfig.Get(cfg, "Cloud:Gcp:CryptoKey");
            options.KmsClient = new ShowcaseOfflineGcpKmsClient();
        });
        await using var gcpProvider = gcpServices.BuildServiceProvider();
        var gcpWrapper = gcpProvider.GetRequiredService<IKmsKeyWrappingProvider>();
        var samplePlainMaterial = RandomNumberGenerator.GetBytes(32);
        var gcpWrapRes = await gcpWrapper.WrapKeyAsync(samplePlainMaterial, "gcp-aad"u8.ToArray());
        using var gcpUnwrapRes = (await gcpWrapper.UnwrapKeyAsync(gcpWrapRes.Value, "gcp-aad"u8.ToArray())).Value;
        Console.WriteLine($"  -> GoogleCloudKmsKeyWrappingProvider: WrapOk={gcpWrapRes.IsSuccess}, UnwrappedBytes={gcpUnwrapRes.Length}");

        Console.WriteLine("\n[5] PKCS#11 Hardware Security Module (HSM) Live C-ABI Execution:");
        using var pkcs11Lib = InProcessPkcs11Harness.CreateNativeLibrary();
        using var sessionA = Pkcs11SessionManager.OpenSession(pkcs11Lib, 1u).Value;
        using var sessionB = Pkcs11SessionManager.OpenSession(pkcs11Lib, new CULong(2)).Value;
        var runtimePin = CryptographicRandom.Shared.GetHexString(8);
        _ = sessionA.Login(runtimePin);
        _ = sessionA.Login(runtimePin.AsSpan());
        _ = sessionA.Login(Encoding.UTF8.GetBytes(runtimePin));

        var sigEngine = new Pkcs11DigitalSignatureEngine(pkcs11Lib, sessionA);
        var hsmKeyId = KeyIdentifier.New();
        Span<byte> hsmSig = stackalloc byte[256];
        var signRes = sigEngine.Sign("HSM-Payload"u8, hsmKeyId, hsmSig, out int hsmSigLen);
        var verifyRes = sigEngine.Verify("HSM-Payload"u8, hsmSig[..hsmSigLen], hsmKeyId);

        using var sessionRsa = new Pkcs11SessionRsa(sessionA, hsmKeyId, InProcessPkcs11Harness.ExportPublicParameters());
        var pubOnly = sessionRsa.ExportParameters(includePrivateParameters: false);
        byte[] rsaSampleData = "Pkcs11SessionRsa-Data"u8.ToArray();
        byte[] rsaSig = sessionRsa.SignData(rsaSampleData, 0, rsaSampleData.Length, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        bool rsaVerifyData = sessionRsa.VerifyData(rsaSampleData, 0, rsaSampleData.Length, rsaSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        bool rsaVerifyHash = sessionRsa.VerifyHash(SHA256.HashData(rsaSampleData), rsaSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        try
        {
            sessionRsa.ImportParameters(pubOnly);
        }
        catch (NotSupportedException)
        {
            // Expected fail-closed behavior for hardware non-importable RSA
        }

        try
        {
            _ = sessionRsa.SignHash(SHA256.HashData(rsaSampleData), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (NotSupportedException)
        {
            // Expected fail-closed behavior enforcing CKM_SHA256_RSA_PKCS SignData
        }

        Console.WriteLine($"  -> PKCS#11 Session & Signing: Sign={signRes.IsSuccess} ({hsmSigLen}b), Verify={verifyRes.IsSuccess}, SessionRsa={rsaVerifyData && rsaVerifyHash}");
        Console.WriteLine($"  -> PKCS#11 Constants: CKR_OK=0x{Pkcs11Constants.CKR_OK:X8}, CKM_SHA256_RSA_PKCS=0x{Pkcs11Constants.CKM_SHA256_RSA_PKCS:X8}");

        Console.WriteLine("\n[6] EricksonLopez.Security.ZeroTrust.PostgreSql — Store & Fail-Closed Contracts:");
        var pgServices = new ServiceCollection();
        pgServices.AddZeroTrustPostgreSqlRevocationStore(opts =>
        {
            opts.ConnectionString = ShowcaseConfig.Get(cfg, "Pg:Conn");
            opts.SchemaName = "public";
            opts.TableName = "token_revocations";
            opts.CommandTimeoutSeconds = 1;
            opts.MaxIdentifierLength = 512;
        });
        await using var pgProvider = pgServices.BuildServiceProvider();
        var pgStore = pgProvider.GetRequiredService<PostgreSqlTokenRevocationStore>();
        var pgOpts = pgProvider.GetRequiredService<IOptions<ZeroTrustPostgreSqlOptions>>().Value;

        // Exercise validation + fail-closed database unavailability handling without blocking
        var emptyRevoke = await pgStore.RevokeTokenAsync(" ", DateTimeOffset.UtcNow.AddMinutes(5));
        var emptyLookup = await pgStore.IsTokenRevokedAsync(" ");
        var emptyPrinRevoke = await pgStore.RevokePrincipalAsync(" ", DateTimeOffset.UtcNow.AddMinutes(5));
        var emptyPrinLookup = await pgStore.IsPrincipalRevokedAsync(" ");
        var schemaFail = await pgStore.EnsureSchemaAsync();
        var purgeFail = await pgStore.PurgeExpiredAsync();
        Console.WriteLine($"  -> PostgreSqlTokenRevocationStore ({pgOpts.SchemaName}.{pgOpts.TableName}): ValidationFailClosed={emptyRevoke.IsFailure && emptyLookup.IsFailure && emptyPrinRevoke.IsFailure && emptyPrinLookup.IsFailure}, UnavailableFailClosed={schemaFail.IsFailure && purgeFail.IsFailure}");

        Console.WriteLine("\n[7] FIDO Alliance MDS3 & HIBP Options:");
        var mds3Options = new Mds3Options
        {
            MetadataBlobUrl = "https://mds3.fidoalliance.org/",
            CacheDuration = TimeSpan.FromHours(24),
            ValidateJwtSignature = true,
            AllowUnknownAuthenticators = false,
            EnforceFreshness = true,
            MaxClockSkew = TimeSpan.FromMinutes(5),
            MaxBlobSizeBytes = 10 * 1024 * 1024,
            RequireFidoCertified = false,
            DisallowedStatuses = [AuthenticatorStatus.Revoked],
        };
        Console.WriteLine($"  -> MDS3 Options: Endpoint={mds3Options.MetadataBlobUrl}, Disallowed={mds3Options.DisallowedStatuses.Length}");

        var hibpServices = new ServiceCollection();
        hibpServices.AddHaveIBeenPwned(opts =>
        {
            opts.UserAgent = "EricksonLopez-Security-Showcase/2.0";
            opts.MaxAllowedBreachCount = 0;
        });
        Console.WriteLine("  -> AddHaveIBeenPwned() registered: IHaveIBeenPwnedClient, IPasswordPwnedValidator");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }

    private sealed class ShowcaseOfflineGcpKmsClient : KeyManagementServiceClient
    {
        public override Task<EncryptResponse> EncryptAsync(EncryptRequest request, CallSettings? callSettings = null) =>
            Task.FromResult(new EncryptResponse { Ciphertext = request.Plaintext });

        public override Task<DecryptResponse> DecryptAsync(DecryptRequest request, CallSettings? callSettings = null) =>
            Task.FromResult(new DecryptResponse { Plaintext = request.Ciphertext });
    }
}
