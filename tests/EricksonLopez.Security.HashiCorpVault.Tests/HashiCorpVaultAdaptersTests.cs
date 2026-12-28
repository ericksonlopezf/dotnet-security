// Copyright © Erickson Lopez. MIT License.
#pragma warning disable CA2012 // Do not incorrectly await ValueTask in NSubstitute setups

namespace EricksonLopez.Security.HashiCorpVault.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.HashiCorpVault.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class HashiCorpVaultAdaptersTests
{
    private sealed class SimulatedVaultHttpHandler : HttpMessageHandler
    {
        private readonly byte[] _transitKek = RandomNumberGenerator.GetBytes(32);

        public ConcurrentDictionary<string, string> Keys { get; } = new(StringComparer.Ordinal);
        public ConcurrentDictionary<string, string> Secrets { get; } = new(StringComparer.Ordinal);
        public int TransitEncryptCalls;
        public int TransitDecryptCalls;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var query = request.RequestUri.Query;

            // 1. Vault Transit Engine Encrypt: /v1/{transitMount}/encrypt/{transitKey}
            if (request.Method == HttpMethod.Post && path.Contains("/encrypt/", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref TransitEncryptCalls);
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                using var doc = JsonDocument.Parse(body);
                var ptBase64 = doc.RootElement.GetProperty("plaintext").GetString()!;
                var ctxBase64 = doc.RootElement.TryGetProperty("context", out var ctxProp) ? (ctxProp.GetString() ?? string.Empty) : string.Empty;

                var pt = Convert.FromBase64String(ptBase64);
                var aad = Convert.FromBase64String(ctxBase64);
                var nonce = RandomNumberGenerator.GetBytes(12);
                var ct = new byte[pt.Length];
                var tag = new byte[16];
                using (var aes = new AesGcm(_transitKek, 16))
                {
                    aes.Encrypt(nonce, pt, ct, tag, aad);
                }

                var blob = new byte[12 + 16 + ct.Length];
                Buffer.BlockCopy(nonce, 0, blob, 0, 12);
                Buffer.BlockCopy(tag, 0, blob, 12, 16);
                Buffer.BlockCopy(ct, 0, blob, 28, ct.Length);

                var vaultCiphertext = $"vault:v1:{Convert.ToBase64String(blob)}";
                var respJson = $"{{\"data\":{{\"ciphertext\":\"{vaultCiphertext}\"}}}}";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(respJson, Encoding.UTF8, "application/json")
                };
            }

            // 2. Vault Transit Engine Decrypt: /v1/{transitMount}/decrypt/{transitKey}
            if (request.Method == HttpMethod.Post && path.Contains("/decrypt/", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref TransitDecryptCalls);
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                using var doc = JsonDocument.Parse(body);
                var vaultCt = doc.RootElement.GetProperty("ciphertext").GetString() ?? string.Empty;
                var ctxBase64 = doc.RootElement.TryGetProperty("context", out var ctxProp) ? (ctxProp.GetString() ?? string.Empty) : string.Empty;

                if (!vaultCt.StartsWith("vault:v1:", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.BadRequest)
                    {
                        Content = new StringContent("{\"errors\":[\"invalid ciphertext format\"]}", Encoding.UTF8, "application/json")
                    };
                }

                var blob = Convert.FromBase64String(vaultCt["vault:v1:".Length..]);
                if (blob.Length <= 28)
                {
                    return new HttpResponseMessage(HttpStatusCode.BadRequest)
                    {
                        Content = new StringContent("{\"errors\":[\"ciphertext too short\"]}", Encoding.UTF8, "application/json")
                    };
                }

                var aad = Convert.FromBase64String(ctxBase64);
                var pt = new byte[blob.Length - 28];
                try
                {
                    using var aes = new AesGcm(_transitKek, 16);
                    aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), pt, aad);
                    var respJson = $"{{\"data\":{{\"plaintext\":\"{Convert.ToBase64String(pt)}\"}}}}";
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(respJson, Encoding.UTF8, "application/json")
                    };
                }
                catch (CryptographicException)
                {
                    return new HttpResponseMessage(HttpStatusCode.BadRequest)
                    {
                        Content = new StringContent("{\"errors\":[\"message authentication failed\"]}", Encoding.UTF8, "application/json")
                    };
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pt);
                }
            }

            // 3. List metadata: /v1/secret/metadata/...keys?list=true
            if (path.Contains("/metadata/", StringComparison.Ordinal) && query.Contains("list=true", StringComparison.Ordinal))
            {
                var allKeys = Keys.Keys.ToArray();
                var keysArray = string.Join(",", allKeys.Select(k => $"\"{k}\""));
                var json = $"{{\"data\":{{\"keys\":[{keysArray}]}}}}";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                };
            }

            // 4. Key data operations: /v1/secret/data/...keys/{keyId}/v{version}
            var keyMarker = "/keys/";
            var keyIdx = path.IndexOf(keyMarker, StringComparison.Ordinal);
            if (keyIdx >= 0)
            {
                var sub = path[(keyIdx + keyMarker.Length)..];
                if (request.Method == HttpMethod.Post)
                {
                    var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                    Keys[sub] = body;
                    return new HttpResponseMessage(HttpStatusCode.OK);
                }

                if (request.Method == HttpMethod.Get)
                {
                    if (Keys.TryGetValue(sub, out var body))
                    {
                        var json = $"{{\"data\":{body}}}";
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(json, Encoding.UTF8, "application/json")
                        };
                    }

                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
            }

            // 5. Secret data operations: /v1/secret/data/{secretName}
            var secretMarker = "/secret/data/";
            var secIdx = path.IndexOf(secretMarker, StringComparison.Ordinal);
            if (secIdx >= 0 && keyIdx < 0)
            {
                var secretName = path[(secIdx + secretMarker.Length)..];
                if (request.Method == HttpMethod.Post)
                {
                    var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                    using var doc = JsonDocument.Parse(body);
                    var val = doc.RootElement.GetProperty("data").GetProperty("value").GetString() ?? string.Empty;
                    Secrets[secretName] = val;
                    return new HttpResponseMessage(HttpStatusCode.OK);
                }

                if (request.Method == HttpMethod.Get)
                {
                    if (Secrets.TryGetValue(secretName, out var val))
                    {
                        var json = $"{{\"data\":{{\"data\":{{\"value\":\"{val}\"}}}}}}";
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(json, Encoding.UTF8, "application/json")
                        };
                    }

                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private sealed class TestHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, Task<HttpResponseMessage>> _handler;

        public TestHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _handler(request);
    }

    private static HttpClient CreateMockHttpClient(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler)
    {
        return new HttpClient(new TestHttpMessageHandler(handler))
        {
            BaseAddress = new Uri("https://127.0.0.1:8200/")
        };
    }

    private static (IOptions<HashiCorpVaultOptions> Options, SimulatedVaultHttpHandler Handler) CreateOptionsWithHandler(Action<HashiCorpVaultOptions>? configure = null)
    {
        var handler = new SimulatedVaultHttpHandler();
        var client = new HttpClient(handler) { BaseAddress = new Uri("https://127.0.0.1:8200/") };
        var options = new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://127.0.0.1:8200/"),
            Token = "s.mock-token",
            HttpClient = client
        };
        configure?.Invoke(options);
        return (Options.Create(options), handler);
    }

    private static IOptions<HashiCorpVaultOptions> CreateOptions(Action<HashiCorpVaultOptions>? configure = null) =>
        CreateOptionsWithHandler(configure).Options;

    [Fact]
    public void HashiCorpVaultOptions_PropertiesGetSetAndRedactedToString()
    {
        var options = new HashiCorpVaultOptions();
        options.VaultUrl.Should().BeNull();
        options.TransitMountPath.Should().Be("transit");
        options.TransitKeyName.Should().Be("master-kek");
        options.KvMountPath.Should().Be("secret");
        options.SecretPathPrefix.Should().Be(string.Empty);
        options.Token.Should().BeNull();
        options.RoleId.Should().BeNull();
        options.SecretId.Should().BeNull();
        options.AppRoleMountPath.Should().Be("approle");
        options.Namespace.Should().BeNull();
        options.HttpClient.Should().BeNull();
        options.AllowInsecureHttpForLocalTesting.Should().BeFalse();

        var url = new Uri("https://vault.custom:8200/");
        options.VaultUrl = url;
        options.TransitMountPath = "custom-transit";
        options.TransitKeyName = "tenant-kek";
        options.KvMountPath = "custom-secret";
        options.SecretPathPrefix = "app/";
        options.Token = "hvs.super-secret-token";
        options.RoleId = "role-abc";
        options.SecretId = "super-secret-role-id";
        options.AppRoleMountPath = "custom-approle";
        options.Namespace = "ns-finance";

        var formatted = options.ToString();
        formatted.Should().NotContain("hvs.super-secret-token");
        formatted.Should().NotContain("super-secret-role-id");
        formatted.Should().Contain("[REDACTED]");
    }

    [Fact]
    public void HashiCorpVault_DefaultOptions_ThrowsInvalidOperationException_WhenVaultUrlNotConfigured()
    {
        var defaultOptions = Options.Create(new HashiCorpVaultOptions());
        var exSecret = Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultSecretStore(defaultOptions));
        exSecret.Message.Should().Contain("HashiCorpVaultOptions.VaultUrl must be configured");

        var exKey = Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultKeyStore(defaultOptions));
        exKey.Message.Should().Contain("HashiCorpVaultOptions.VaultUrl must be configured");
    }

    [Fact]
    public void HashiCorpVaultClient_ConstructorValidation()
    {
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultClient(null!));

        var noUrl = new HashiCorpVaultOptions { VaultUrl = null };
        Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(noUrl));

        var noAuth = new HashiCorpVaultOptions { VaultUrl = new Uri("https://127.0.0.1:8200"), Token = null, RoleId = null, SecretId = null };
        Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(noAuth));

        var roleOnly = new HashiCorpVaultOptions { VaultUrl = new Uri("https://127.0.0.1:8200"), Token = null, RoleId = "my-role", SecretId = null };
        Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(roleOnly));

        var secretOnly = new HashiCorpVaultOptions { VaultUrl = new Uri("https://127.0.0.1:8200"), Token = null, RoleId = null, SecretId = "my-secret" };
        Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(secretOnly));

        using var clientDefaultHttp = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://127.0.0.1:8200"),
            Token = "s.token",
            HttpClient = null
        });
        clientDefaultHttp.Should().NotBeNull();
    }

    [Fact]
    public void HashiCorpVault_Constructors_NullArgumentChecks()
    {
        var options = CreateOptions();

        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultKeyStore((IOptions<HashiCorpVaultOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<HashiCorpVaultKeyStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultKeyStore(options, null!));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultKeyStore((IHashiCorpVaultClient)null!));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultKeyStore((IOptions<HashiCorpVaultOptions>)null!));

        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultSecretStore((IOptions<HashiCorpVaultOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<HashiCorpVaultSecretStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultSecretStore(options, null!));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultSecretStore((IHashiCorpVaultClient)null!));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultSecretStore((IOptions<HashiCorpVaultOptions>)null!));
    }

    [Fact]
    public void AddHashiCorpVaultSecurity_RegistersServicesAndValidatesNullArguments()
    {
        IServiceCollection nullServices = null!;
        Assert.Throws<ArgumentNullException>(() => nullServices.AddHashiCorpVaultSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddHashiCorpVaultSecurity(_ => { }));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddHashiCorpVaultSecurity(null!));

        var services = new ServiceCollection();
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>));
        services.AddHashiCorpVaultSecurity(o =>
        {
            o.VaultUrl = new Uri("https://127.0.0.1:8200/");
            o.Token = "s.token";
        });

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IKeyStore>().Should().BeOfType<HashiCorpVaultKeyStore>();
        provider.GetRequiredService<ISecretStore>().Should().BeOfType<HashiCorpVaultSecretStore>();
    }

    [Fact]
    public async Task HashiCorpVault_Stores_Dispose_ClearsResourcesAndGuardsPostDispose()
    {
        var options = CreateOptions();
        var keyStore = new HashiCorpVaultKeyStore(options);
        var secretStore = new HashiCorpVaultSecretStore(options);

        var keyId = KeyIdentifier.Prefixed("vault-disp");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        (await keyStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();

        keyStore.Dispose();
        secretStore.Dispose();
        keyStore.Dispose();
        secretStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.GetKeyAsync(keyId, version).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.SaveKeyAsync(key).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.ListMetadataAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => secretStore.GetSecretAsync("any").AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => secretStore.SetSecretAsync("any", "val").AsTask());
    }

    [Fact]
    public async Task HashiCorpVaultKeyStore_TransitEnvelopeWrapping_ZeroPlaintextDekInKv_AndAadContextVerification()
    {
        var (options, handler) = CreateOptionsWithHandler();
        using var keyStore = new HashiCorpVaultKeyStore(options);

        var keyId = new KeyIdentifier("vault-transit-dek");
        var version = KeyVersion.Initial;
        var rawDek = RandomNumberGenerator.GetBytes(32);
        var rawBase64 = Convert.ToBase64String(rawDek);
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.FromSpan(rawDek));

        (await keyStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        handler.TransitEncryptCalls.Should().Be(1);

        // Verify KV v2 stores ONLY Transit ciphertext ("vault:v1:..."), NEVER raw Base64 DEK or "key_bytes"
        handler.Keys.Should().ContainKey("vault-transit-dek/v1");
        var kvRecord = handler.Keys["vault-transit-dek/v1"];
        kvRecord.Should().NotContain(rawBase64);
        kvRecord.Should().NotContain("key_bytes");
        kvRecord.Should().Contain("\"ciphertext\":\"vault:v1:");
        kvRecord.Should().Contain("\"envelope_binding\":");

        var roundtrip = await keyStore.GetKeyAsync(keyId, version);
        roundtrip.IsSuccess.Should().BeTrue();
        roundtrip.Value.GetKeyBytes().ToArray().Should().Equal(rawDek);
        handler.TransitDecryptCalls.Should().Be(1);

        // UpdateStatusAsync and ListMetadataAsync MUST NOT invoke Transit /decrypt or /encrypt (zero plaintext DEK exposure!)
        var decryptCountBefore = handler.TransitDecryptCalls;
        var encryptCountBefore = handler.TransitEncryptCalls;

        (await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).IsSuccess.Should().BeTrue();
        (await keyStore.ListMetadataAsync()).Value.Should().ContainSingle().Which.Status.Should().Be(KeyStatus.Retired);

        handler.TransitDecryptCalls.Should().Be(decryptCountBefore);
        handler.TransitEncryptCalls.Should().Be(encryptCountBefore);

        // Tampering with 'purpose' in KV v2 causes Transit context AAD mismatch -> Security.AuthenticationTagMismatch!
        handler.Keys["vault-transit-dek/v1"] = handler.Keys["vault-transit-dek/v1"]
            .Replace("\"purpose\":\"Encryption\"", "\"purpose\":\"Signing\"", StringComparison.Ordinal);

        var tamperedGet = await keyStore.GetKeyAsync(keyId, version);
        tamperedGet.IsFailure.Should().BeTrue();
        tamperedGet.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public async Task HashiCorpVaultSecretStore_AndKeyStore_DisambiguateCollidingIdentifiers()
    {
        var options = CreateOptions(o => o.SecretPathPrefix = "kv/data/");
        using var secretStore = new HashiCorpVaultSecretStore(options);
        using var keyStore = new HashiCorpVaultKeyStore(options);

        (await secretStore.SetSecretAsync("tenant_a", "val-underscore")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant.a", "val-dot")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant-a", "val-hyphen")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("TENANT-A", "val-upper")).IsSuccess.Should().BeTrue();

        (await secretStore.GetSecretAsync("tenant_a")).Value.UnsafeValue.Should().Be("val-underscore");
        (await secretStore.GetSecretAsync("tenant.a")).Value.UnsafeValue.Should().Be("val-dot");
        (await secretStore.GetSecretAsync("tenant-a")).Value.UnsafeValue.Should().Be("val-hyphen");
        (await secretStore.GetSecretAsync("TENANT-A")).Value.UnsafeValue.Should().Be("val-upper");

        var dekA = RandomNumberGenerator.GetBytes(32);
        var dekB = RandomNumberGenerator.GetBytes(32);
        var idUnderscore = new KeyIdentifier("tenant_a");
        var idDot = new KeyIdentifier("tenant.a");

        (await keyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(idUnderscore, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow),
            SecretBuffer.FromSpan(dekA)))).IsSuccess.Should().BeTrue();

        (await keyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(idDot, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow),
            SecretBuffer.FromSpan(dekB)))).IsSuccess.Should().BeTrue();

        (await keyStore.GetKeyAsync(idUnderscore, KeyVersion.Initial)).Value.GetKeyBytes().ToArray().Should().Equal(dekA);
        (await keyStore.GetKeyAsync(idDot, KeyVersion.Initial)).Value.GetKeyBytes().ToArray().Should().Equal(dekB);
    }

    [Fact]
    public async Task HashiCorpVaultKeyStore_ListMetadata_UpdateStatus_AndRevocationLifecycle()
    {
        var options = CreateOptions();
        using var keyStore = new HashiCorpVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("vault");
        var m1 = new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var m2 = new KeyMetadata(keyId, new KeyVersion(2), KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", DateTimeOffset.UtcNow);
        var m3 = new KeyMetadata(keyId, new KeyVersion(3), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);

        await keyStore.SaveKeyAsync(new CryptographicKey(m1, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m2, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m3, SecretBuffer.CreateRandom(32)));

        var allList = (await keyStore.ListMetadataAsync()).Value;
        allList.Should().HaveCount(3);
        allList[0].Version.Value.Should().Be(3);
        allList[1].Version.Value.Should().Be(2);
        allList[2].Version.Value.Should().Be(1);

        var encList = (await keyStore.ListMetadataAsync(KeyPurpose.Encryption)).Value;
        encList.Should().HaveCount(2);

        // Retire leaves RevokedAtUtc null
        (await keyStore.UpdateStatusAsync(keyId, new KeyVersion(1), KeyStatus.Retired)).IsSuccess.Should().BeTrue();
        var retired = (await keyStore.GetKeyAsync(keyId, new KeyVersion(1))).Value;
        retired.Metadata.Status.Should().Be(KeyStatus.Retired);
        retired.Metadata.RevokedAtUtc.Should().BeNull();

        // Revoke sets RevokedAtUtc
        (await keyStore.UpdateStatusAsync(keyId, new KeyVersion(1), KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        var revoked = (await keyStore.GetKeyAsync(keyId, new KeyVersion(1))).Value;
        revoked.Metadata.Status.Should().Be(KeyStatus.Revoked);
        revoked.Metadata.RevokedAtUtc.Should().NotBeNull();

        // Missing key returns KeyNotFound
        var missingKeyId = KeyIdentifier.Prefixed("missing");
        (await keyStore.GetKeyAsync(missingKeyId, KeyVersion.Initial)).Error.Code.Should().Be("Security.KeyNotFound");
        (await keyStore.UpdateStatusAsync(missingKeyId, KeyVersion.Initial, KeyStatus.Destroyed)).Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public async Task HashiCorpVaultClient_AppRoleAuthentication_TokenCaching_Namespace_AndFailures()
    {
        var loginCalls = 0;
        using var httpClient = CreateMockHttpClient(async req =>
        {
            var uri = req.RequestUri!.ToString();
            if (uri.Contains("v1/auth/approle/login", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref loginCalls);
                req.Headers.GetValues("X-Vault-Namespace").First().Should().Be("my-ns");
                var body = await req.Content!.ReadAsStringAsync();
                body.Should().Contain("test-role").And.Contain("test-secret");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"auth\":{\"client_token\":\"s.mock-approle-token\",\"lease_duration\":300}}", Encoding.UTF8, "application/json")
                };
            }

            if (uri.Contains("v1/secret/data/test-secret", StringComparison.Ordinal))
            {
                req.Headers.GetValues("X-Vault-Token").First().Should().Be("s.mock-approle-token");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"data\":{\"data\":{\"value\":\"hello-world\"}}}", Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://127.0.0.1:8200/"),
            RoleId = "test-role",
            SecretId = "test-secret",
            Namespace = "my-ns",
            HttpClient = httpClient
        });

        var res1 = await client.ReadKvSecretAsync("test-secret", CancellationToken.None);
        var res2 = await client.ReadKvSecretAsync("test-secret", CancellationToken.None);
        res1.Value.Should().Be("hello-world");
        res2.Value.Should().Be("hello-world");
        loginCalls.Should().Be(1);

        // 401 failure
        using var client401 = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://127.0.0.1:8200/"),
            RoleId = "bad",
            SecretId = "bad",
            HttpClient = CreateMockHttpClient(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("{\"errors\":[\"invalid credentials\"]}")
            }))
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() => client401.ReadKvSecretAsync("s", CancellationToken.None).AsTask());
    }

    [Fact]
    public async Task HashiCorpVaultClient_ReadKeyDataAsync_MalformedOrPlaintextKvRecords_FailClosed()
    {
        var keyId = new KeyIdentifier("strict-vault-key");
        var version = KeyVersion.Initial;
        string currentPayload = "{}";

        using var httpClient = CreateMockHttpClient(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(currentPayload, Encoding.UTF8, "application/json")
        }));

        using var client = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://127.0.0.1:8200/"),
            Token = "s.token",
            HttpClient = httpClient
        });

        // Missing inner data -> KeyNotFound
        currentPayload = "{\"data\":{}}";
        var missingInner = await client.ReadKeyDataAsync(keyId, version, CancellationToken.None);
        missingInner.IsFailure.Should().BeTrue();
        missingInner.Error.Code.Should().Be("Security.KeyNotFound");

        // Legacy raw Base64 key_bytes or non-vault: ciphertext, mismatched IDs, invalid enums -> InvalidCiphertext
        var validBinding = Convert.ToBase64String(new byte[32]);
        var invalidRecords = new[]
        {
            "{\"data\":{\"data\":{}}}",
            "{\"data\":{\"data\":{\"key_bytes\":\"AQID\",\"key_id\":\"strict-vault-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"not-vault-prefix\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"strict-vault-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"wrong-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"strict-vault-key\",\"version\":\"99\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"strict-vault-key\",\"version\":\"1\",\"purpose\":\"InvalidPurpose\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"strict-vault-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"777\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}",
            $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"{validBinding}\",\"key_id\":\"strict-vault-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"   \",\"created_at\":\"2026-01-01T00:00:00Z\"}}}}}}"
        };

        foreach (var payload in invalidRecords)
        {
            currentPayload = payload;
            var res = await client.ReadKeyDataAsync(keyId, version, CancellationToken.None);
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Security.InvalidCiphertext");
        }
    }

    [Fact]
    public void HashiCorpVaultClient_Serializers_ProduceValidAotJsonWithoutPlaintextKeyBytesInKv()
    {
        var appRoleBytes = HashiCorpVaultClient.SerializeAppRoleLogin("role-alpha", "secret-beta");
        using (var doc = JsonDocument.Parse(appRoleBytes))
        {
            doc.RootElement.GetProperty("role_id").GetString().Should().Be("role-alpha");
            doc.RootElement.GetProperty("secret_id").GetString().Should().Be("secret-beta");
        }

        var kvBytes = HashiCorpVaultClient.SerializeKvSecretWrite("super-secret-password");
        using (var doc = JsonDocument.Parse(kvBytes))
        {
            doc.RootElement.GetProperty("data").GetProperty("value").GetString().Should().Be("super-secret-password");
        }

        var keyId = KeyIdentifier.Prefixed("k-test");
        var version = new KeyVersion(3);
        var now = DateTimeOffset.UtcNow;
        var meta = new KeyMetadata(keyId, version, KeyPurpose.Signing, KeyStatus.Retired, "HMAC-SHA256", now, now.AddDays(30), now.AddDays(5));
        var rawDek = new byte[] { 10, 20, 30, 40 };
        var aad = HashiCorpVaultClient.BuildCanonicalAad(meta);
        var binding = HashiCorpVaultClient.ComputeEnvelopeBindingBase64(rawDek, aad);

        var keyWriteBytes = HashiCorpVaultClient.SerializeKeyDataWrite(meta, "vault:v1:wrappedCiphertext", binding);
        using (var doc = JsonDocument.Parse(keyWriteBytes))
        {
            var data = doc.RootElement.GetProperty("data");
            data.TryGetProperty("key_bytes", out _).Should().BeFalse();
            data.GetProperty("ciphertext").GetString().Should().Be("vault:v1:wrappedCiphertext");
            data.GetProperty("envelope_binding").GetString().Should().Be(binding);
            data.GetProperty("key_id").GetString().Should().Be(keyId.Value);
            data.GetProperty("version").GetString().Should().Be("3");
            data.GetProperty("purpose").GetString().Should().Be("Signing");
            data.GetProperty("status").GetString().Should().Be("Retired");
            data.GetProperty("algorithm").GetString().Should().Be("HMAC-SHA256");
        }
    }

    [Fact]
    public async Task HashiCorpVault_CancelledToken_ThrowsOperationCanceledException()
    {
        var options = CreateOptions();
        using var secretStore = new HashiCorpVaultSecretStore(options);
        using var keyStore = new HashiCorpVaultKeyStore(options);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var keyId = KeyIdentifier.Prefixed("vault");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.GetSecretAsync("test", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.SetSecretAsync("test", "val", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.SaveKeyAsync(key, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.GetKeyAsync(keyId, version, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.ListMetadataAsync(cancellationToken: cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired, cts.Token).AsTask());
    }
}
