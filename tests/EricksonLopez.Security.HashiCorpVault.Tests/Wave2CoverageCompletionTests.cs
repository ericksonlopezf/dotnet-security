// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.HashiCorpVault.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    private sealed class ProgrammableHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public ProgrammableHandler(Func<HttpRequestMessage, HttpResponseMessage> syncHandler)
            : this((req, _) => Task.FromResult(syncHandler(req)))
        {
        }

        public ProgrammableHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) =>
            _handler = handler;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _handler(request, cancellationToken);
    }

    private sealed class NonSeekableStream : Stream
    {
        private readonly byte[] _data;
        private int _offset;

        public NonSeekableStream(byte[] data) => _data = data;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(count, _data.Length - _offset);
            Buffer.BlockCopy(_data, _offset, buffer, offset, n);
            _offset += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = Math.Min(buffer.Length, _data.Length - _offset);
            _data.AsSpan(_offset, n).CopyTo(buffer.Span);
            _offset += n;
            return ValueTask.FromResult(n);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class StubVaultClient : IHashiCorpVaultClient
    {
        public Result<string> ReadSecretResult { get; set; } = Result<string>.Success("s");

        public Result WriteSecretResult { get; set; } = Result.Success();

        public Result WriteKeyResult { get; set; } = Result.Success();

        public Result<VaultKeyData> ReadKeyResult { get; set; } =
            SecurityError.KeyNotFound("missing");

        public Result UpdateStatusResult { get; set; } = Result.Success();

        public Result<IReadOnlyList<KeyMetadata>> ListResult { get; set; } =
            Result<IReadOnlyList<KeyMetadata>>.Success([]);

        public int DisposeCalls { get; private set; }

        public ValueTask<Result<string>> ReadKvSecretAsync(string secretName, CancellationToken cancellationToken) =>
            ValueTask.FromResult(ReadSecretResult);

        public ValueTask<Result> WriteKvSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken) =>
            ValueTask.FromResult(WriteSecretResult);

        public ValueTask<Result> WriteKeyDataAsync(KeyIdentifier keyId, KeyVersion version, KeyMetadata metadata, byte[] keyBytes, CancellationToken cancellationToken) =>
            ValueTask.FromResult(WriteKeyResult);

        public ValueTask<Result<VaultKeyData>> ReadKeyDataAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken) =>
            ValueTask.FromResult(ReadKeyResult);

        public ValueTask<Result> UpdateKeyStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken) =>
            ValueTask.FromResult(UpdateStatusResult);

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListKeyMetadataAsync(KeyPurpose? purpose, CancellationToken cancellationToken) =>
            ValueTask.FromResult(ListResult);

        public void Dispose() => DisposeCalls++;
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage OversizedHeaderResponse(HttpStatusCode status = HttpStatusCode.OK)
    {
        var content = new ByteArrayContent([1, 2, 3]);
        content.Headers.ContentLength = HashiCorpVaultClient.MaxResponseBytes + 100;
        return new HttpResponseMessage(status) { Content = content };
    }

    private static HashiCorpVaultClient CreateTokenClient(
        HttpMessageHandler handler,
        string prefix = "app",
        string? ns = "ns1")
    {
        var httpClient = new HttpClient(handler); // BaseAddress left null intentionally to test auto-assignment
        return new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com/custom"),
            Token = "s.root-token",
            SecretPathPrefix = prefix,
            Namespace = ns,
            HttpClient = httpClient
        });
    }

    [Fact]
    public void Normalizer_PathValidator_And_InjectedStoreConstructors_CoverAllBranches()
    {
        VaultIdentifierNormalizer.NormalizeSegment("abc09").Should().Be("abc09");
        VaultIdentifierNormalizer.NormalizeSegment("abc!def").Should().StartWith("abc-def--");
        VaultIdentifierNormalizer.NormalizeSegment("abc_def").Should().StartWith("abc-def--");
        VaultIdentifierNormalizer.NormalizeSegment("abc~def").Should().StartWith("abc-def--");
        VaultIdentifierNormalizer.NormalizeSegment("abc!!!").Should().StartWith("abc--");
        VaultIdentifierNormalizer.NormalizeSegment("$$$").Should().StartWith("id--");
        VaultIdentifierNormalizer.NormalizeSegment("-lead").Should().StartWith("lead--");
        VaultIdentifierNormalizer.NormalizeSegment("trail-").Should().StartWith("trail--");
        VaultIdentifierNormalizer.NormalizeSegment("two--hyphens").Should().StartWith("two-hyphens--");
        VaultIdentifierNormalizer.NormalizeSegment(new string('a', 70)).Should().StartWith(new string('a', 64) + "--");
        VaultIdentifierNormalizer.NormalizeSecretPath("Folder_1/Sub_Key").Should().Contain("/");

        VaultPathValidator.ValidateKeyIdentifier(default).Error.Code.Should().Be("Security.KeyNotFound");
        VaultPathValidator.ValidateKeyIdentifier(new KeyIdentifier(".hidden")).IsFailure.Should().BeTrue();
        VaultPathValidator.ValidateKeyIdentifier(new KeyIdentifier("bad space")).IsFailure.Should().BeTrue();
        VaultPathValidator.EscapePath(string.Empty).Should().BeEmpty();
        Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateSecretPathPrefix("   ", "p"));
        Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateSecretPathPrefix("/", "p"));
        Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateNamespace("   ", "ns"));
        Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateNamespace(" padded ", "ns"));

        // Relative VaultUrl rejected
        Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("relative/path", UriKind.Relative),
            Token = "t"
        }));

        // Owned HttpClient creation & idempotent Dispose + internal properties
        using (var ownedClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("http://127.0.0.1:8200"),
            AllowInsecureHttpForLocalTesting = true,
            Token = "tok-1"
        }))
        {
            ownedClient.ClientToken.Should().Be("tok-1");
            ownedClient.TokenExpiresAtUtc.Should().Be(DateTimeOffset.MaxValue);
            ownedClient.Dispose();
            ownedClient.Dispose();
        }

        // Injected client constructors on HashiCorpVaultKeyStore and HashiCorpVaultSecretStore
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultKeyStore((IHashiCorpVaultClient)null!));
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultSecretStore(null!));

        var stub = new StubVaultClient();
        using (var ks = new HashiCorpVaultKeyStore(stub))
        {
            ks.Dispose();
            ks.Dispose();
        }

        using (var ss1 = new HashiCorpVaultSecretStore(stub, options: null))
        using (var ss2 = new HashiCorpVaultSecretStore(stub, new HashiCorpVaultOptions { SecretPathPrefix = "app" }))
        {
            ss1.NormalizeKey("sec").Should().Be("sec");
            ss2.NormalizeKey("sec").Should().Be("app/sec");
            ss1.Dispose();
            ss1.Dispose();
        }

        stub.DisposeCalls.Should().Be(0);

        var isValidTransition = typeof(HashiCorpVaultClient).GetMethod("IsValidStatusTransition", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isValidTransition.Invoke(null, [(KeyStatus)999, KeyStatus.Active])!).Should().BeFalse();

        // Generated regex full-match capture, non-zero start anchor, empty input, and trailing '\n' before '$' branches
        foreach (var regexMethodName in new[] { "GetValidSegmentRegex", "GetValidMountRegex" })
        {
            var regex = (Regex)typeof(VaultPathValidator).GetMethod(regexMethodName, BindingFlags.Static | BindingFlags.NonPublic)!.Invoke(null, null)!;
            regex.IsMatch(string.Empty).Should().BeFalse();
            regex.Match("abc_1").Value.Should().Be("abc_1");
            regex.Match("abc_1", 1).Value.Should().BeEmpty();
            regex.Match("abc\n").Value.Should().Be("abc");
            regex.Match("abc\nx").Value.Should().BeEmpty();
        }
    }

    [Fact]
    public async Task StoreWrappers_And_AppRoleConcurrencyAndErrorBranches_AreCovered()
    {
        var stub = new StubVaultClient
        {
            ReadSecretResult = SecurityError.SecretNotFound("missing"),
            ReadKeyResult = SecurityError.KeyNotFound("missing")
        };

        using var ks = new HashiCorpVaultKeyStore(stub);
        using var ss = new HashiCorpVaultSecretStore(stub);

        (await ss.GetSecretAsync("valid-sec")).Error.Code.Should().Be("Security.SecretNotFound");
        (await ks.UpdateStatusAsync(new KeyIdentifier("k1"), new KeyVersion(1), (KeyStatus)999)).Error.Code.Should().Be("Security.PolicyViolation");
        (await ks.UpdateStatusAsync(new KeyIdentifier(".bad"), new KeyVersion(1), KeyStatus.Retired)).IsFailure.Should().BeTrue();
        (await ks.GetKeyAsync(new KeyIdentifier("k1"), new KeyVersion(1))).Error.Code.Should().Be("Security.KeyNotFound");

        // Owned stores idempotent Dispose
        var ownedOpts = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com/"),
            Token = "tok"
        });
        using (var ownedKs = new HashiCorpVaultKeyStore(ownedOpts))
        using (var ownedSs = new HashiCorpVaultSecretStore(ownedOpts))
        {
            ownedKs.Dispose();
            ownedKs.Dispose();
            ownedSs.Dispose();
            ownedSs.Dispose();
        }

        // AppRole double-checked lock race + AppRole error branches
        var loginGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstLoginEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var loginCount = 0;

        using var raceHandler = new ProgrammableHandler(async (req, _) =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/login", StringComparison.Ordinal))
            {
                if (Interlocked.Increment(ref loginCount) == 1)
                {
                    firstLoginEntered.TrySetResult();
                    await loginGate.Task;
                }

                return JsonResponse(HttpStatusCode.OK, "{\"auth\":{\"client_token\":\"approle-tok\",\"lease_duration\":\"not-int\"}}");
            }

            return JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"value\":\"ok\"}}}");
        });

        using var raceClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com/"),
            RoleId = "role-1",
            SecretId = "sec-1",
            Namespace = "ent-ns",
            HttpClient = new HttpClient(raceHandler)
        });

        var t1 = raceClient.ReadKvSecretAsync("sec1", CancellationToken.None).AsTask();
        await firstLoginEntered.Task;
        var t2 = raceClient.ReadKvSecretAsync("sec2", CancellationToken.None).AsTask();
        await Task.Delay(30);
        loginGate.SetResult();

        (await t1).Value.Should().Be("ok");
        (await t2).Value.Should().Be("ok");
        loginCount.Should().Be(1);

        // AppRole failure responses: oversized body, whitespace token, missing auth object
        foreach (var respFactory in new Func<HttpResponseMessage>[]
        {
            () => OversizedHeaderResponse(),
            () => JsonResponse(HttpStatusCode.OK, "{\"auth\":{\"client_token\":\"   \"}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"unexpected\":1}")
        })
        {
            using var h = new ProgrammableHandler(_ => respFactory());
            using var c = new HashiCorpVaultClient(new HashiCorpVaultOptions
            {
                VaultUrl = new Uri("https://vault.example.com/"),
                RoleId = "r",
                SecretId = "s",
                HttpClient = new HttpClient(h)
            });
            await Assert.ThrowsAsync<InvalidOperationException>(() => c.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
        }
    }

    [Fact]
    public async Task KvSecrets_BoundedStream_And_DirectClientValidationGuards_AreCovered()
    {
        var step = 0;
        var chunkedOverflowBytes = new byte[HashiCorpVaultClient.MaxResponseBytes + 1024];
        Array.Fill(chunkedOverflowBytes, (byte)'x');

        using var handler = new ProgrammableHandler(_ =>
        {
            return (++step) switch
            {
                1 => new HttpResponseMessage(HttpStatusCode.NotFound),
                2 => OversizedHeaderResponse(),
                3 => JsonResponse(HttpStatusCode.InternalServerError, "server-err"),
                4 => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"value\":123}}}"),
                5 => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"other\":42}}}"),
                6 => JsonResponse(HttpStatusCode.OK, "{\"data\":{}}"),
                7 => JsonResponse(HttpStatusCode.OK, "{malformed"),
                8 => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new NonSeekableStream(chunkedOverflowBytes)) },
                9 => JsonResponse(HttpStatusCode.InternalServerError, "write-err"),
                10 => OversizedHeaderResponse(HttpStatusCode.BadGateway),
                _ => new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = null }
            };
        });

        using var client = CreateTokenClient(handler);

        // Invalid path guards on client methods
        (await client.ReadKvSecretAsync("../bad", CancellationToken.None)).IsFailure.Should().BeTrue();
        (await client.WriteKvSecretAsync("../bad", "v", CancellationToken.None)).IsFailure.Should().BeTrue();
        var dummyMeta = new KeyMetadata(new KeyIdentifier("k"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES", DateTimeOffset.UtcNow);
        (await client.WriteKeyDataAsync(default, new KeyVersion(1), dummyMeta, [1], CancellationToken.None)).Error.Code.Should().Be("Security.KeyNotFound");
        (await client.ReadKeyDataAsync(default, new KeyVersion(1), CancellationToken.None)).Error.Code.Should().Be("Security.KeyNotFound");
        (await client.UpdateKeyStatusAsync(new KeyIdentifier("k"), new KeyVersion(1), (KeyStatus)999, CancellationToken.None)).Error.Code.Should().Be("Security.PolicyViolation");
        (await client.UpdateKeyStatusAsync(default, new KeyVersion(1), KeyStatus.Retired, CancellationToken.None)).Error.Code.Should().Be("Security.KeyNotFound");

        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Code.Should().Be("Security.SecretNotFound");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Code.Should().Be("Security.PayloadTooLarge");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Code.Should().Be("Security.InvalidCiphertext");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Value.Should().BeEmpty();
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Value.Should().Contain("other");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Code.Should().Be("Security.SecretNotFound");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Description.Should().Contain("malformed JSON");
        (await client.ReadKvSecretAsync("sec", CancellationToken.None)).Error.Code.Should().Be("Security.PayloadTooLarge");

        (await client.WriteKvSecretAsync("sec", "v", CancellationToken.None)).Error.Description.Should().Contain("write-err");
        (await client.WriteKvSecretAsync("sec", "v", CancellationToken.None)).Error.Description.Should().Contain("exceeds");
        (await client.WriteKvSecretAsync("sec", "v", CancellationToken.None)).IsFailure.Should().BeTrue();

        var readBounded = typeof(HashiCorpVaultClient).GetMethod("ReadBoundedContentBytesAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
        var nullContentRes = await (ValueTask<Result<byte[]>>)readBounded.Invoke(null, [null, CancellationToken.None])!;
        nullContentRes.IsSuccess.Should().BeTrue();
        nullContentRes.Value.Should().BeEmpty();
    }

    [Fact]
    public async Task KeyData_Transit_KvEnvelope_And_StatusTransitions_AllBranches_AreCovered()
    {
        var keyId = new KeyIdentifier("vault-key");
        var ver = new KeyVersion(1);
        var now = DateTimeOffset.UtcNow;
        var metaWithDates = new KeyMetadata(
            keyId,
            ver,
            KeyPurpose.Encryption,
            KeyStatus.Active,
            "AES-256-GCM",
            now,
            now.AddDays(10),
            now);

        Func<HttpRequestMessage, HttpResponseMessage> activeRoute = _ => JsonResponse(HttpStatusCode.OK, "{}");
        using var handler = new ProgrammableHandler(req => activeRoute(req));
        using var client = CreateTokenClient(handler, prefix: string.Empty, ns: null);

        // 1. WriteKeyDataAsync -> TransitEncryptAsync error branches + KV envelope write error branches
        foreach (var transitResp in new Func<HttpResponseMessage>[]
        {
            () => OversizedHeaderResponse(),
            () => JsonResponse(HttpStatusCode.InternalServerError, "enc-fail"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"plain:bad\"}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{}}"),
            () => JsonResponse(HttpStatusCode.OK, "{bad-json")
        })
        {
            activeRoute = _ => transitResp();
            (await client.WriteKeyDataAsync(keyId, ver, metaWithDates, [1, 2, 3], CancellationToken.None)).IsFailure.Should().BeTrue();
        }

        // TransitEncrypt succeeds, KV write fails with normal error body, oversized error body, then succeeds (covering ExpiresAtUtc & RevokedAtUtc)
        activeRoute = req => req.RequestUri!.AbsolutePath.Contains("/encrypt/", StringComparison.Ordinal)
            ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:abcd\"}}")
            : JsonResponse(HttpStatusCode.InternalServerError, "kv-write-err");
        (await client.WriteKeyDataAsync(keyId, ver, metaWithDates, [1, 2, 3], CancellationToken.None)).Error.Description.Should().Contain("kv-write-err");

        activeRoute = req => req.RequestUri!.AbsolutePath.Contains("/encrypt/", StringComparison.Ordinal)
            ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:abcd\"}}")
            : OversizedHeaderResponse(HttpStatusCode.BadGateway);
        (await client.WriteKeyDataAsync(keyId, ver, metaWithDates, [1, 2, 3], CancellationToken.None)).IsFailure.Should().BeTrue();

        activeRoute = req => req.RequestUri!.AbsolutePath.Contains("/encrypt/", StringComparison.Ordinal)
            ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:abcd\"}}")
            : JsonResponse(HttpStatusCode.OK, "{}");
        (await client.WriteKeyDataAsync(keyId, ver, metaWithDates, [1, 2, 3], CancellationToken.None)).IsSuccess.Should().BeTrue();

        // 2. ReadKeyDataAsync -> ReadKvKeyEnvelopeBySegmentAsync error branches + binding checks + TransitDecryptAsync error branches
        foreach (var kvReadResp in new Func<HttpResponseMessage>[]
        {
            () => new HttpResponseMessage(HttpStatusCode.NotFound),
            () => OversizedHeaderResponse(),
            () => JsonResponse(HttpStatusCode.InternalServerError, "kv-read-err"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{}}"),
            () => JsonResponse(HttpStatusCode.OK, "{bad-json")
        })
        {
            activeRoute = _ => kvReadResp();
            (await client.ReadKeyDataAsync(keyId, ver, CancellationToken.None)).IsFailure.Should().BeTrue();
        }

        string MakeKvEnvelopeJson(string bindingB64, KeyStatus status = KeyStatus.Active, string? revStr = null)
        {
            var createdStr = now.ToString("O", CultureInfo.InvariantCulture);
            var revField = revStr is not null ? $",\"revoked_at\":\"{revStr}\"" : string.Empty;
            return $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abcd\",\"envelope_binding\":\"{bindingB64}\",\"key_id\":\"vault-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"{status}\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"{createdStr}\"{revField}}}}}}}";
        }

        // Malformed Base64 envelope_binding & wrong-length envelope_binding
        activeRoute = _ => JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson("%%%bad-b64%%%"));
        (await client.ReadKeyDataAsync(keyId, ver, CancellationToken.None)).Error.Description.Should().Contain("malformed Base64 envelope_binding");

        activeRoute = _ => JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson("AAAA"));
        (await client.ReadKeyDataAsync(keyId, ver, CancellationToken.None)).Error.Description.Should().Contain("invalid envelope_binding length");

        var zeroBindingB64 = Convert.ToBase64String(new byte[32]);

        // TransitDecryptAsync error responses
        foreach (var decryptResp in new Func<HttpResponseMessage>[]
        {
            () => OversizedHeaderResponse(),
            () => JsonResponse(HttpStatusCode.BadRequest, "bad-aad"),
            () => JsonResponse(HttpStatusCode.InternalServerError, "dec-err"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"plaintext\":\"%%%bad-b64%%%\"}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"plaintext\":\"   \"}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{}}"),
            () => JsonResponse(HttpStatusCode.OK, "{bad-json")
        })
        {
            activeRoute = req => req.RequestUri!.AbsolutePath.Contains("/decrypt/", StringComparison.Ordinal)
                ? decryptResp()
                : JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64));
            (await client.ReadKeyDataAsync(keyId, ver, CancellationToken.None)).IsFailure.Should().BeTrue();
        }

        // TransitDecryptAsync succeeds, but VerifyEnvelopeBinding mismatches
        var validDekB64 = Convert.ToBase64String(new byte[32]);
        activeRoute = req => req.RequestUri!.AbsolutePath.Contains("/decrypt/", StringComparison.Ordinal)
            ? JsonResponse(HttpStatusCode.OK, $"{{\"data\":{{\"plaintext\":\"{validDekB64}\"}}}}")
            : JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64));
        (await client.ReadKeyDataAsync(keyId, ver, CancellationToken.None)).Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // 3. UpdateKeyStatusAsync: 404 read failure + all valid & invalid status transitions
        activeRoute = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Retired, CancellationToken.None)).Error.Code.Should().Be("Security.KeyNotFound");

        var nowIso = now.ToString("O", CultureInfo.InvariantCulture);
        activeRoute = req => req.Method == HttpMethod.Get
            ? JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64, KeyStatus.Active, nowIso))
            : JsonResponse(HttpStatusCode.OK, "{}");
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Active, CancellationToken.None)).IsSuccess.Should().BeTrue();
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Revoked, CancellationToken.None)).IsSuccess.Should().BeTrue();

        activeRoute = req => req.Method == HttpMethod.Get
            ? JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64, KeyStatus.Retired))
            : JsonResponse(HttpStatusCode.OK, "{}");
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Active, CancellationToken.None)).Error.Code.Should().Be("Security.InvalidKeyTransition");
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Revoked, CancellationToken.None)).IsSuccess.Should().BeTrue();
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Destroyed, CancellationToken.None)).IsSuccess.Should().BeTrue();

        activeRoute = _ => JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64, KeyStatus.Revoked));
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Active, CancellationToken.None)).Error.Code.Should().Be("Security.InvalidKeyTransition");

        activeRoute = _ => JsonResponse(HttpStatusCode.OK, MakeKvEnvelopeJson(zeroBindingB64, KeyStatus.Destroyed));
        (await client.UpdateKeyStatusAsync(keyId, ver, KeyStatus.Active, CancellationToken.None)).Error.Code.Should().Be("Security.InvalidKeyTransition");
    }

    [Fact]
    public async Task ListKeyMetadata_VersionDiscovery_And_TryParseKvKeyEnvelope_AllBranches_AreCovered()
    {
        var nowStr = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var validBind = Convert.ToBase64String(new byte[32]);

        Func<HttpRequestMessage, HttpResponseMessage> route = _ => JsonResponse(HttpStatusCode.OK, "{}");
        using var handler = new ProgrammableHandler(req => route(req));
        using var client = CreateTokenClient(handler);

        // 1. Top-level ListKeyMetadataAsync errors: 404, oversized, 500, malformed JSON, non-data keys shapes
        route = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Value.Should().BeEmpty();

        route = _ => OversizedHeaderResponse();
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Error.Code.Should().Be("Security.PayloadTooLarge");

        route = _ => JsonResponse(HttpStatusCode.InternalServerError, "list-err");
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Error.Description.Should().Contain("list keys failed");

        route = _ => JsonResponse(HttpStatusCode.OK, "{bad");
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Error.Description.Should().Contain("malformed JSON");

        route = _ => JsonResponse(HttpStatusCode.OK, "{\"no_data\":1}");
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Value.Should().BeEmpty();

        route = _ => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":123}}");
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Value.Should().BeEmpty();

        // 2. Malformed direct entries in TryParseListedSegmentAndVersion
        foreach (var badEntry in new[] { "no-slash", "/v1", "seg/v", "a/b/v1", "seg/x1", "seg/vxx", "seg/v0" })
        {
            route = _ => JsonResponse(HttpStatusCode.OK, $"{{\"data\":{{\"keys\":[\"  \",123,\"{badEntry}\"]}}}}");
            (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Error.Description.Should().Contain("malformed key path entry");
        }

        // 3. Folder version discovery ListVersionsForSegmentAsync: 404, oversized, 500, malformed JSON, invalid version names, valid versions + envelope read error + purpose filter
        foreach (var verListResp in new Func<HttpResponseMessage>[]
        {
            () => OversizedHeaderResponse(),
            () => JsonResponse(HttpStatusCode.InternalServerError, "ver-err"),
            () => JsonResponse(HttpStatusCode.OK, "{bad-ver-json"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"x1\"]}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"vabc\"]}}"),
            () => JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"v0\"]}}")
        })
        {
            route = req => req.RequestUri!.AbsolutePath.EndsWith("/keys", StringComparison.Ordinal)
                ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"seg1/\"]}}")
                : verListResp();
            (await client.ListKeyMetadataAsync(null, CancellationToken.None)).IsFailure.Should().BeTrue();
        }

        // Folder 404 returns empty + direct "seg2/v1" succeeds with purpose filter mismatch & match
        var validEnvelopeResp = $"{{\"data\":{{\"data\":{{\"ciphertext\":\"vault:v1:abcd\",\"envelope_binding\":\"{validBind}\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Signing\",\"status\":\"Active\",\"algorithm\":\"RSA\",\"created_at\":\"{nowStr}\",\"expires_at\":\"{nowStr}\",\"revoked_at\":\"{nowStr}\"}}}}}}";
        route = req =>
        {
            var p = req.RequestUri!.AbsolutePath;
            if (p.EndsWith("/keys", StringComparison.Ordinal))
            {
                return JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"emptyfolder/\",\"folder1/\",\"seg2/v1\"]}}");
            }

            if (p.EndsWith("/emptyfolder", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            if (p.EndsWith("/folder1", StringComparison.Ordinal))
            {
                return JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"v1/\"]}}");
            }

            if (p.Contains("/folder1/v1", StringComparison.Ordinal))
            {
                return JsonResponse(HttpStatusCode.OK, validEnvelopeResp.Replace("\"seg2\"", "\"folder1\""));
            }

            return JsonResponse(HttpStatusCode.OK, validEnvelopeResp);
        };

        var filteredOut = await client.ListKeyMetadataAsync(KeyPurpose.Encryption, CancellationToken.None);
        filteredOut.IsSuccess.Should().BeTrue();
        filteredOut.Value.Should().BeEmpty();

        var filteredIn = await client.ListKeyMetadataAsync(KeyPurpose.Signing, CancellationToken.None);
        filteredIn.IsSuccess.Should().BeTrue();
        filteredIn.Value.Should().HaveCount(2);

        // Envelope read failure during ListKeyMetadataAsync
        route = req => req.RequestUri!.AbsolutePath.EndsWith("/keys", StringComparison.Ordinal)
            ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"seg2/v1\"]}}")
            : new HttpResponseMessage(HttpStatusCode.NotFound);
        (await client.ListKeyMetadataAsync(null, CancellationToken.None)).Error.Code.Should().Be("Security.KeyNotFound");

        // 4. TryParseKvKeyEnvelope all malformed field branches via ReadKeyDataAsync
        string[] invalidInnerObjects =
        [
            "{}",
            "{\"ciphertext\":123}",
            "{\"ciphertext\":\"plain:bad\"}",
            "{\"ciphertext\":\"vault:v1:x\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"  \"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"  \"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"wrong-id\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"abc\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"0\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"2\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"  \"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"1\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Bogus\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"  \"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"1\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Bogus\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"  \"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\"}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":1}",
            "{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"bad\"}",
            $"{{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":123}}",
            $"{{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":\"bad\"}}",
            $"{{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":123}}",
            $"{{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":\"bad\"}}"
        ];

        foreach (var inner in invalidInnerObjects)
        {
            route = _ => JsonResponse(HttpStatusCode.OK, $"{{\"data\":{{\"data\":{inner}}}}}");
            var r = await client.ReadKeyDataAsync(new KeyIdentifier("seg2"), new KeyVersion(1), CancellationToken.None);
            r.IsFailure.Should().BeTrue(inner);
            r.Error.Code.Should().Be("Security.InvalidCiphertext");
        }

        // Explicit JSON null expires_at & revoked_at
        var nullDatesInner = $"{{\"ciphertext\":\"vault:v1:x\",\"envelope_binding\":\"AAAA\",\"key_id\":\"seg2\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":null,\"revoked_at\":null}}";
        route = _ => JsonResponse(HttpStatusCode.OK, $"{{\"data\":{{\"data\":{nullDatesInner}}}}}");
        (await client.ReadKeyDataAsync(new KeyIdentifier("seg2"), new KeyVersion(1), CancellationToken.None))
            .Error.Description.Should().Contain("invalid envelope_binding length");
    }
}
