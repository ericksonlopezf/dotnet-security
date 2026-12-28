// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.HashiCorpVault.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class VaultGapClosureMutationTests
{
    private sealed class StubVaultClient : IHashiCorpVaultClient
    {
        private readonly VaultKeyData? _keyData;
        public int DisposeCount { get; private set; }
        public int WriteKeyCalls { get; private set; }
        public int ReadKeyCalls { get; private set; }
        public byte[]? LastWrittenKeyBytes { get; private set; }

        public StubVaultClient(VaultKeyData? keyData = null) => _keyData = keyData;

        public ValueTask<Result<string>> ReadKvSecretAsync(string secretName, CancellationToken cancellationToken)
            => ValueTask.FromResult(Result<string>.Success("stub"));

        public ValueTask<Result> WriteKvSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken)
            => ValueTask.FromResult(Result.Success());

        public ValueTask<Result<VaultKeyData>> ReadKeyDataAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken)
        {
            ReadKeyCalls++;
            return ValueTask.FromResult(Result<VaultKeyData>.Success(_keyData!));
        }

        public ValueTask<Result> WriteKeyDataAsync(KeyIdentifier keyId, KeyVersion version, KeyMetadata metadata, byte[] keyBytes, CancellationToken cancellationToken)
        {
            WriteKeyCalls++;
            LastWrittenKeyBytes = keyBytes;
            return ValueTask.FromResult(Result.Success());
        }

        public ValueTask<Result> UpdateKeyStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken)
            => ValueTask.FromResult(Result.Success());

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListKeyMetadataAsync(KeyPurpose? purpose, CancellationToken cancellationToken)
            => ValueTask.FromResult(Result<IReadOnlyList<KeyMetadata>>.Success(Array.Empty<KeyMetadata>()));

        public void Dispose() => DisposeCount++;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _handler(request, cancellationToken);
    }

    private sealed class NonSeekableChunkStream : Stream
    {
        private readonly byte[] _data;
        private int _offset;
        private readonly int _chunkSize;

        public NonSeekableChunkStream(byte[] data, int chunkSize = 4096)
        {
            _data = data;
            _chunkSize = chunkSize;
        }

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
            var remaining = _data.Length - _offset;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(Math.Min(count, _chunkSize), remaining);
            Buffer.BlockCopy(_data, _offset, buffer, offset, toCopy);
            _offset += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var remaining = _data.Length - _offset;
            if (remaining <= 0)
            {
                return ValueTask.FromResult(0);
            }

            var toCopy = Math.Min(Math.Min(buffer.Length, _chunkSize), remaining);
            _data.AsSpan(_offset, toCopy).CopyTo(buffer.Span);
            _offset += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ChunkedHttpContent : HttpContent
    {
        private readonly byte[] _data;
        private readonly bool _setContentLength;

        public ChunkedHttpContent(byte[] data, bool setContentLength)
        {
            _data = data;
            _setContentLength = setContentLength;
            if (setContentLength)
            {
                Headers.ContentLength = data.Length;
            }
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            => stream.WriteAsync(_data, 0, _data.Length);

        protected override Task<Stream> CreateContentReadStreamAsync()
            => Task.FromResult<Stream>(new NonSeekableChunkStream(_data));

        protected override bool TryComputeLength(out long length)
        {
            length = _data.Length;
            return _setContentLength;
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json)
    {
        return new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }

    private static HashiCorpVaultOptions CreateTokenOptions(HttpMessageHandler handler, Action<HashiCorpVaultOptions>? configure = null)
    {
        var opts = new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.internal:8200"),
            Token = "hvs.test-token",
            HttpClient = new HttpClient(handler)
            {
                BaseAddress = new Uri("https://vault.example.internal:8200/")
            }
        };
        configure?.Invoke(opts);
        return opts;
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ValidateSecretName_EmptyOrWhitespace_ReturnsSecretNotFoundWithExpectedDescription(string secretName)
    {
        var result = VaultPathValidator.ValidateSecretName(secretName);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Be("The secret 'Empty secret name.' was not found.");
    }

    [Theory]
    [InlineData("\\secret")]
    [InlineData("sec\\ret")]
    [InlineData("?secret")]
    [InlineData("#secret")]
    [InlineData("%secret")]
    [InlineData("\0secret")]
    [InlineData("sec\nret")]
    public void ValidateSecretName_ProhibitedCharEvenAtIndexZero_ReturnsPolicyViolationWithExactMessage(string secretName)
    {
        var result = VaultPathValidator.ValidateSecretName(secretName);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Secret name contains prohibited characters (backslash, query, fragment, percent, control).");
    }

    [Theory]
    [InlineData("/secret")]
    [InlineData("secret/")]
    [InlineData("/secret/")]
    public void ValidateSecretName_LeadingOrTrailingSlash_ReturnsPolicyViolationWithExactMessage(string secretName)
    {
        var result = VaultPathValidator.ValidateSecretName(secretName);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Secret name cannot start or end with a forward slash.");
    }

    [Fact]
    public void ValidateSecretName_ConsecutiveSlashes_ReturnsPolicyViolationWithExactMessage()
    {
        var result = VaultPathValidator.ValidateSecretName("a//b");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Consecutive slashes are not permitted.");
    }

    [Theory]
    [InlineData(".")]
    [InlineData("a/.")]
    [InlineData("..")]
    [InlineData("a/../b")]
    public void ValidateSecretName_SingleOrDoubleDotTraversal_ReturnsPolicyViolationWithExactMessage(string secretName)
    {
        var result = VaultPathValidator.ValidateSecretName(secretName);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Directory traversal tokens ('.' or '..') are strictly prohibited.");
    }

    [Fact]
    public void ValidateSecretName_SegmentStartingWithDot_ReturnsPolicyViolationWithExactMessage()
    {
        var result = VaultPathValidator.ValidateSecretName("folder/.hidden");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Path segment cannot start with a dot.");
    }

    [Fact]
    public void ValidateSecretName_InvalidCharacterInSegment_ReturnsPolicyViolationWithExactMessage()
    {
        var result = VaultPathValidator.ValidateSecretName("folder/bad$seg");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Segment 'bad$seg' contains invalid characters.");
    }

    [Fact]
    public void ValidateKeyIdentifier_DefaultEmptyKeyId_ReturnsKeyNotFoundWithExactDescription()
    {
        var result = VaultPathValidator.ValidateKeyIdentifier(default);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Be("The cryptographic key with identifier 'Key identifier is empty.' was not found.");
    }

    [Theory]
    [InlineData("\\key")]
    [InlineData("key\\x")]
    [InlineData("?key")]
    [InlineData("#key")]
    [InlineData("%key")]
    [InlineData("/key")]
    [InlineData("\0key")]
    [InlineData("k\tey")]
    [InlineData(".")]
    [InlineData("..")]
    public void ValidateKeyIdentifier_ProhibitedCharOrTraversal_ReturnsPolicyViolationWithExactMessage(string rawKey)
    {
        var result = VaultPathValidator.ValidateKeyIdentifier(new KeyIdentifier(rawKey));
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        var sanitized = rawKey.Replace('\0', '_').Replace('\t', '_');
        result.Error.Description.Should().Be($"Security policy 'VaultPathSanitization' violation: Key identifier '{sanitized}' contains prohibited characters or traversal tokens.");
    }

    [Fact]
    public void ValidateKeyIdentifier_StartingWithDot_ReturnsPolicyViolationWithExactMessage()
    {
        var result = VaultPathValidator.ValidateKeyIdentifier(new KeyIdentifier(".dotkey"));
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Key identifier '.dotkey' cannot start with a dot.");
    }

    [Fact]
    public void ValidateKeyIdentifier_InvalidCharacter_ReturnsPolicyViolationWithExactMessage()
    {
        var result = VaultPathValidator.ValidateKeyIdentifier(new KeyIdentifier("bad$key"));
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Be("Security policy 'VaultPathSanitization' violation: Key identifier 'bad$key' contains invalid characters.");
    }

    [Fact]
    public void EscapePath_MultiSegmentWithSpacesAndEmpty_EscapesEachSegmentOnly()
    {
        VaultPathValidator.EscapePath(string.Empty).Should().BeEmpty();
        VaultPathValidator.EscapePath("a b/c+d").Should().Be("a%20b/c%2Bd");
    }

    [Fact]
    public void ValidateMountPath_NullWhitespaceOrInvalid_ThrowsArgumentExceptionWithExactMessage()
    {
        var exEmpty = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateMountPath("   ", "mount"));
        exEmpty.ParamName.Should().Be("mount");

        var exBad = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateMountPath("bad/mount", "mount"));
        exBad.ParamName.Should().Be("mount");
        exBad.Message.Should().StartWith("Mount or Transit key identifier 'bad/mount' contains invalid characters. Only alphanumeric, hyphen, and underscore allowed.");
    }

    [Fact]
    public void ValidateSecretPathPrefix_NullEmptyWhitespaceSlashOrInvalid_EnforcesAllContracts()
    {
        VaultPathValidator.ValidateSecretPathPrefix(null, "p");
        VaultPathValidator.ValidateSecretPathPrefix(string.Empty, "p");
        VaultPathValidator.ValidateSecretPathPrefix("app-env", "p");
        VaultPathValidator.ValidateSecretPathPrefix("app-env/", "p");

        var exWs = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateSecretPathPrefix("   ", "p"));
        exWs.Message.Should().StartWith("SecretPathPrefix cannot consist solely of whitespace.");

        var exRoot = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateSecretPathPrefix("/", "p"));
        exRoot.Message.Should().StartWith("SecretPathPrefix cannot be a root forward slash.");

        var exInvalid = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateSecretPathPrefix("app/../bad", "p"));
        exInvalid.Message.Should().StartWith("Invalid SecretPathPrefix: ");
    }

    [Fact]
    public void ValidateNamespace_ControlOrUntrimmedWhitespace_ThrowsWithExactMessage()
    {
        VaultPathValidator.ValidateNamespace(null, "ns");
        VaultPathValidator.ValidateNamespace(string.Empty, "ns");
        VaultPathValidator.ValidateNamespace("tenant/a", "ns");

        var exWs = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateNamespace("   ", "ns"));
        exWs.Message.Should().StartWith("Vault Namespace contains prohibited control characters or leading/trailing whitespace.");

        var exTrim = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateNamespace(" ns ", "ns"));
        exTrim.Message.Should().StartWith("Vault Namespace contains prohibited control characters or leading/trailing whitespace.");

        var exCtrl = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateNamespace("ns\r\n", "ns"));
        exCtrl.Message.Should().StartWith("Vault Namespace contains prohibited control characters or leading/trailing whitespace.");
    }

    [Theory]
    [InlineData("a", "a")]
    [InlineData("z", "z")]
    [InlineData("0", "0")]
    [InlineData("9", "9")]
    [InlineData("a-z-0-9", "a-z-0-9")]
    public void NormalizeSegment_CanonicalBoundarySlugs_ReturnedVerbatim(string input, string expected)
    {
        VaultIdentifierNormalizer.NormalizeSegment(input).Should().Be(expected);
    }

    [Fact]
    public void NormalizeSegment_BoundaryLength64Vs65AndSpecialCases_NormalizesDeterministically()
    {
        VaultIdentifierNormalizer.NormalizeSegment(new string('a', 64)).Should().Be(new string('a', 64));
        VaultIdentifierNormalizer.NormalizeSegment(new string('a', 65)).Should().Contain("--");

        VaultIdentifierNormalizer.NormalizeSegment("A").Should().StartWith("a--");
        VaultIdentifierNormalizer.NormalizeSegment("Z").Should().StartWith("z--");
        VaultIdentifierNormalizer.NormalizeSegment("A!---").Should().StartWith("a--");
        VaultIdentifierNormalizer.NormalizeSegment("!!!").Should().StartWith("id--");
        VaultIdentifierNormalizer.NormalizeSegment("a--b").Should().StartWith("a-b--");

        Assert.Throws<ArgumentException>(() => VaultIdentifierNormalizer.NormalizeSegment("   "));
    }

    [Fact]
    public void NormalizeSecretPath_MultipleMixedCaseSegments_NormalizesEachSegment()
    {
        var normalized = VaultIdentifierNormalizer.NormalizeSecretPath("FolderA/Secret_1");
        normalized.Should().Contain("/");
        normalized.Split('/')[0].Should().StartWith("foldera--");
        normalized.Split('/')[1].Should().StartWith("secret-1--");
    }

    [Fact]
    public void AddHashiCorpVaultSecurity_NullServicesOrConfigure_ThrowsArgumentNullException()
    {
        IServiceCollection? nullServices = null;
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddHashiCorpVaultSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddHashiCorpVaultSecurity(_ => { }));

        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => services.AddHashiCorpVaultSecurity(null!));
    }

    [Fact]
    public async Task KeyStore_AllGuardsNullInvalidStatusAndDispose_EnforceContracts()
    {
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.NotFound, "{}")));
        var ownedOpts = Options.Create(CreateTokenOptions(handler));
        var ownedStore = new HashiCorpVaultKeyStore(ownedOpts);

        await Assert.ThrowsAsync<ArgumentNullException>(() => ownedStore.SaveKeyAsync(null!).AsTask());

        var invalidKeyId = new KeyIdentifier("bad/key");
        var badSave = await ownedStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(invalidKeyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow),
            SecretBuffer.FromSpan(new byte[32])));
        badSave.IsFailure.Should().BeTrue();
        badSave.Error.Code.Should().Be("Security.PolicyViolation");

        var badGet = await ownedStore.GetKeyAsync(invalidKeyId, new KeyVersion(1));
        badGet.IsFailure.Should().BeTrue();
        badGet.Error.Code.Should().Be("Security.PolicyViolation");

        var badStatus = await ownedStore.UpdateStatusAsync(new KeyIdentifier("good-key"), new KeyVersion(1), (KeyStatus)999);
        badStatus.IsFailure.Should().BeTrue();
        badStatus.Error.Code.Should().Be("Security.PolicyViolation");
        badStatus.Error.Description.Should().Be("Security policy 'InvalidKeyStatus' violation: Undefined key status value '999'.");

        // Save/Get through internal constructor also exercises ZeroMemory paths
        byte[] returnedDek = new byte[32];
        RandomNumberGenerator.Fill(returnedDek);
        var meta = new KeyMetadata(new KeyIdentifier("k1"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var stubClient = new StubVaultClient(new VaultKeyData(meta, returnedDek));

        var nonOwnedStore = new HashiCorpVaultKeyStore(stubClient);
        using (var key = new CryptographicKey(meta, SecretBuffer.FromSpan(new byte[32])))
        {
            (await nonOwnedStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        }
        using (var fetched = (await nonOwnedStore.GetKeyAsync(meta.KeyId, meta.Version)).Value)
        {
            fetched.Metadata.KeyId.Should().Be(meta.KeyId);
        }
        returnedDek.Should().AllBeEquivalentTo((byte)0);

        nonOwnedStore.Dispose();
        stubClient.DisposeCount.Should().Be(0);

        ownedStore.Dispose();
        ownedStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.SaveKeyAsync(null!).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.GetKeyAsync(new KeyIdentifier("k"), new KeyVersion(1)).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.ListMetadataAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.UpdateStatusAsync(new KeyIdentifier("k"), new KeyVersion(1), KeyStatus.Retired).AsTask());
    }

    [Fact]
    public async Task SecretStore_PrefixValidationNullValueAndDispose_EnforceContracts()
    {
        var stubClient = new StubVaultClient();
        Assert.Throws<ArgumentException>(() => new HashiCorpVaultSecretStore(stubClient, new HashiCorpVaultOptions { SecretPathPrefix = "../escape" }));

        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.NotFound, "{}")));
        var ownedOpts = Options.Create(CreateTokenOptions(handler));
        var ownedStore = new HashiCorpVaultSecretStore(ownedOpts);

        await Assert.ThrowsAsync<ArgumentNullException>(() => ownedStore.SetSecretAsync("valid-secret", null!).AsTask());

        ownedStore.Dispose();
        ownedStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.GetSecretAsync("a").AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedStore.SetSecretAsync("a", "b").AsTask());
    }

    [Fact]
    public void ClientCtor_ValidationErrors_ThrowExpectedExceptionsAndMessages()
    {
        Assert.Throws<ArgumentNullException>(() => new HashiCorpVaultClient(null!));

        Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions()));

        var relEx = Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("relative/vault", UriKind.Relative),
            Token = "t"
        }));
        relEx.Message.Should().StartWith("HashiCorp Vault URI must be an absolute URI.");

        var httpEx = Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("http://vault.external.example:8200"),
            AllowInsecureHttpForLocalTesting = false,
            Token = "t"
        }));
        httpEx.Message.Should().StartWith("HashiCorp Vault URI must use HTTPS. Cleartext http:// is permitted strictly for loopback addresses when AllowInsecureHttpForLocalTesting is explicitly enabled.");

        Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            AppRoleMountPath = "bad/mount",
            Token = "t"
        }));

        var authEx = Assert.Throws<InvalidOperationException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200")
        }));
        authEx.Message.Should().Be("HashiCorpVault authentication requires either a static Token or both RoleId and SecretId (AppRole).");

        using var badClient = new HttpClient { BaseAddress = new Uri("http://vault.external.example:8200") };
        var clientUriEx = Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            Token = "t",
            HttpClient = badClient
        }));
        clientUriEx.Message.Should().StartWith("HashiCorp Vault URI must use HTTPS.");
    }

    [Fact]
    public async Task Client_OwnedHttpClientLoopbackAndUnownedHttpClientDispose_BehaveProperly()
    {
        // Local loopback HTTP listener with no trailing slash in VaultUrl and null HttpClient
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var acceptTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync();
            await using var stream = tcp.GetStream();
            var buf = new byte[4096];
            _ = await stream.ReadAsync(buf);
            var body = "{\"data\":{\"data\":{\"value\":\"ok\"}}}"u8.ToArray();
            var header = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(header);
            await stream.WriteAsync(body);
        });

        var ownedClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri($"http://127.0.0.1:{port}"),
            AllowInsecureHttpForLocalTesting = true,
            Token = "hvs.local"
        });

        var res = await ownedClient.ReadKvSecretAsync("alpha", CancellationToken.None);
        res.IsSuccess.Should().BeTrue();
        res.Value.Should().Be("ok");
        await acceptTask;

        ownedClient.Dispose();
        ownedClient.Dispose();

        // Caller-supplied HttpClient must NOT be disposed when HashiCorpVaultClient is disposed
        using var externalHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.OK, "{}")));
        using var externalHttpClient = new HttpClient(externalHandler);
        var unownedClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            Token = "hvs.ext",
            HttpClient = externalHttpClient
        });
        externalHttpClient.BaseAddress!.AbsoluteUri.Should().Be("https://vault.example:8200/");
        unownedClient.Dispose();

        // External HttpClient must still be usable after client.Dispose()
        using var postDisposeResponse = await externalHttpClient.GetAsync("v1/test");
        postDisposeResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Client_AllMethodsAfterDispose_ThrowObjectDisposedException()
    {
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.OK, "{}")));
        var client = new HashiCorpVaultClient(CreateTokenOptions(handler));
        client.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ReadKvSecretAsync("s", CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.WriteKvSecretAsync("s", "v", CancellationToken.None).AsTask());
        var meta = new KeyMetadata(new KeyIdentifier("k"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES", DateTimeOffset.UtcNow);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, new byte[16], CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.UpdateKeyStatusAsync(meta.KeyId, meta.Version, KeyStatus.Retired, CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ListKeyMetadataAsync(null, CancellationToken.None).AsTask());
    }

    [Fact]
    public async Task Client_AppRoleCachingConcurrentAndLeaseBounds_CachesAndComputesExpiry()
    {
        var loginCalls = 0;
        var loginEntered = new ManualResetEventSlim(false);
        var releaseLogin = new ManualResetEventSlim(false);
        string? seenLoginNamespace = null;
        string? seenReqNamespace = null;
        string? seenContentTypeCharset = null;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path.EndsWith("/v1/auth/approle/login", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref loginCalls);
                seenLoginNamespace = req.Headers.TryGetValues("X-Vault-Namespace", out var ns) ? string.Join(",", ns) : null;
                seenContentTypeCharset = req.Content?.Headers.ContentType?.CharSet;
                loginEntered.Set();
                releaseLogin.Wait(ct);
                return JsonResponse(HttpStatusCode.OK, "{\"auth\":{\"client_token\":\"hvs.app1\",\"lease_duration\":40}}");
            }

            seenReqNamespace = req.Headers.TryGetValues("X-Vault-Namespace", out var rns) ? string.Join(",", rns) : null;
            return JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"value\":\"secret1\"}}}");
        });

        using var client = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "role-1",
            SecretId = "secret-1",
            Namespace = "corp/ns",
            HttpClient = new HttpClient(handler)
            {
                BaseAddress = new Uri("https://vault.example:8200/")
            }
        });

        var beforeLogin = DateTimeOffset.UtcNow;
        var t1Ready = new ManualResetEventSlim(false);
        Result<string> r1 = default;
        Result<string> r2 = default;
        var thread1 = new Thread(() =>
        {
            t1Ready.Set();
            r1 = client.ReadKvSecretAsync("sec1", CancellationToken.None).AsTask().GetAwaiter().GetResult();
        })
        { IsBackground = true };
        thread1.Start();
        t1Ready.Wait();
        loginEntered.Wait();

        var thread2 = new Thread(() =>
        {
            r2 = client.ReadKvSecretAsync("sec1", CancellationToken.None).AsTask().GetAwaiter().GetResult();
        })
        { IsBackground = true };
        thread2.Start();
        Thread.Sleep(50);
        releaseLogin.Set();

        thread1.Join();
        thread2.Join();
        var afterLogin = DateTimeOffset.UtcNow;

        r1.IsSuccess.Should().BeTrue();
        r2.IsSuccess.Should().BeTrue();
        loginCalls.Should().Be(1);
        seenLoginNamespace.Should().Be("corp/ns");
        seenReqNamespace.Should().Be("corp/ns");
        seenContentTypeCharset.Should().Be("utf-8");

        // lease_duration = 40 -> Math.Max(30, 40 - 30) = 30s (distinguishes Math.Min(30,10)=10 and 40+30=70)
        client.TokenExpiresAtUtc.Should().BeOnOrAfter(beforeLogin.AddSeconds(28));
        client.TokenExpiresAtUtc.Should().BeOnOrBefore(afterLogin.AddSeconds(32));

        // Third sequential call hits fast cached path
        var r3 = await client.ReadKvSecretAsync("sec1", CancellationToken.None);
        r3.IsSuccess.Should().BeTrue();
        loginCalls.Should().Be(1);
    }

    [Fact]
    public async Task Client_AppRoleFailures_ThrowExactInvalidOperationMessages()
    {
        // 1. Non-success HTTP status
        var failHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.Forbidden, "denied")));
        using (var c = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r",
            SecretId = "s",
            HttpClient = new HttpClient(failHandler) { BaseAddress = new Uri("https://vault.example:8200/") }
        }))
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => c.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
            ex.Message.Should().Be("HashiCorp Vault AppRole login failed (Forbidden): denied");
        }

        // 2. Oversized login response (> MaxResponseBytes)
        var bigHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedHttpContent(new byte[HashiCorpVaultClient.MaxResponseBytes + 1], setContentLength: true)
        }));
        using (var c = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r",
            SecretId = "s",
            HttpClient = new HttpClient(bigHandler) { BaseAddress = new Uri("https://vault.example:8200/") }
        }))
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => c.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
            ex.Message.Should().Contain("exceeds the");
        }

        // 3. auth is not an object
        var nonObjAuth = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"auth\":\"not-obj\"}")));
        using (var c = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r",
            SecretId = "s",
            HttpClient = new HttpClient(nonObjAuth) { BaseAddress = new Uri("https://vault.example:8200/") }
        }))
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => c.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
            ex.Message.Should().Be("HashiCorp Vault AppRole response lacked the 'auth' object.");
        }

        // 4. client_token whitespace
        var emptyTok = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"auth\":{\"client_token\":\"   \"}}")));
        using (var c = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r",
            SecretId = "s",
            HttpClient = new HttpClient(emptyTok) { BaseAddress = new Uri("https://vault.example:8200/") }
        }))
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => c.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
            ex.Message.Should().Be("HashiCorp Vault AppRole response did not contain a valid client_token.");
        }
    }

    [Fact]
    public async Task Client_EmptyNamespaceAndPrefix_OmitsNamespaceHeaderAndDoubleSlashes()
    {
        bool? hasNamespaceHeader = null;
        string? seenPath = null;
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            hasNamespaceHeader = req.Headers.Contains("X-Vault-Namespace");
            seenPath = req.RequestUri!.AbsolutePath;
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[]}}"));
        });

        using var client = new HashiCorpVaultClient(CreateTokenOptions(handler, o =>
        {
            o.Namespace = string.Empty;
            o.SecretPathPrefix = string.Empty;
        }));

        var listed = await client.ListKeyMetadataAsync(null, CancellationToken.None);
        listed.IsSuccess.Should().BeTrue();
        hasNamespaceHeader.Should().BeFalse();
        seenPath.Should().Be("/v1/secret/metadata/keys");
    }

    [Fact]
    public async Task Client_ReadKvSecretMissingInnerDataAndNonStringValue_BehavesPredictably()
    {
        var handlerMissingInner = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"value\":\"wrong-level\"}}")));
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(handlerMissingInner)))
        {
            var r = await c.ReadKvSecretAsync("s1", CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Code.Should().Contain("NotFound");
        }

        var handlerNumValue = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"value\":123}}}")));
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(handlerNumValue)))
        {
            var r = await c.ReadKvSecretAsync("s1", CancellationToken.None);
            r.IsSuccess.Should().BeTrue();
            r.Value.Should().BeEmpty();
        }
    }

    [Fact]
    public async Task Client_BoundedResponseExactLimitAndStreamOverflow_EnforcesExact1MiBBoundary()
    {
        // Exactly MaxResponseBytes with Content-Length header set -> MUST SUCCEED
        var jsonPrefix = "{\"data\":{\"data\":{\"value\":\""u8.ToArray();
        var jsonSuffix = "\"}}}"u8.ToArray();
        var exactPayload = new byte[HashiCorpVaultClient.MaxResponseBytes];
        Array.Fill(exactPayload, (byte)'x');
        Buffer.BlockCopy(jsonPrefix, 0, exactPayload, 0, jsonPrefix.Length);
        Buffer.BlockCopy(jsonSuffix, 0, exactPayload, exactPayload.Length - jsonSuffix.Length, jsonSuffix.Length);

        var exactHeaderHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedHttpContent(exactPayload, setContentLength: true)
        }));
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(exactHeaderHandler)))
        {
            var r = await c.ReadKvSecretAsync("exact-hdr", CancellationToken.None);
            r.IsSuccess.Should().BeTrue();
            r.Value.Length.Should().Be(exactPayload.Length - jsonPrefix.Length - jsonSuffix.Length);
        }

        // Exactly MaxResponseBytes without Content-Length header (chunked stream) -> MUST SUCCEED
        var exactStreamHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedHttpContent(exactPayload, setContentLength: false)
        }));
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(exactStreamHandler)))
        {
            var r = await c.ReadKvSecretAsync("exact-stream", CancellationToken.None);
            r.IsSuccess.Should().BeTrue();
        }

        // MaxResponseBytes + 1 without Content-Length header -> MUST FAIL with PayloadTooLarge
        var overPayload = new byte[HashiCorpVaultClient.MaxResponseBytes + 1];
        Array.Fill(overPayload, (byte)'y');
        var overStreamHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedHttpContent(overPayload, setContentLength: false)
        }));
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(overStreamHandler)))
        {
            var r = await c.ReadKvSecretAsync("over-stream", CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Contain("exceeded the maximum permitted size");
        }
    }

    [Fact]
    public async Task Client_TransitEncryptAndDecryptErrorPaths_ReturnExactErrors()
    {
        var meta = new KeyMetadata(new KeyIdentifier("k1"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        byte[] dek = new byte[32];

        // Encrypt 500
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.InternalServerError, "boom"))))))
        {
            var r = await c.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, dek, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Encryption operation failed: Vault Transit encrypt failed with status InternalServerError: boom");
        }

        // Encrypt missing vault: prefix
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"plain:abc\"}}"))))))
        {
            var r = await c.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, dek, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Encryption operation failed: Vault Transit encrypt response did not contain a valid 'vault:' ciphertext envelope.");
        }

        // Encrypt malformed JSON
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{bad-json"))))))
        {
            var r = await c.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, dek, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Encryption operation failed: Vault Transit encrypt response contained malformed JSON.");
        }

        // Helper KV record generator for decrypt tests
        var canonicalAad = HashiCorpVaultClient.BuildCanonicalAad(meta);
        var validBinding = HashiCorpVaultClient.ComputeEnvelopeBindingBase64(new byte[32], canonicalAad);
        var kvRecordJson = "{\"data\":{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"" + validBinding + "\",\"key_id\":\"k1\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"" + meta.CreatedAtUtc.ToString("O") + "\"}}}";

        // Decrypt 500
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.Method == HttpMethod.Get
                ? JsonResponse(HttpStatusCode.OK, kvRecordJson)
                : JsonResponse(HttpStatusCode.InternalServerError, "dec-err"))))))
        {
            var r = await c.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Decryption operation failed: Vault Transit decrypt failed with status InternalServerError: dec-err");
        }

        // Decrypt malformed Base64
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.Method == HttpMethod.Get
                ? JsonResponse(HttpStatusCode.OK, kvRecordJson)
                : JsonResponse(HttpStatusCode.OK, "{\"data\":{\"plaintext\":\"not!base64!\"}}"))))))
        {
            var r = await c.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Decryption operation failed: Vault Transit decrypt response contained malformed Base64 plaintext.");
        }

        // Decrypt missing plaintext property
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.Method == HttpMethod.Get
                ? JsonResponse(HttpStatusCode.OK, kvRecordJson)
                : JsonResponse(HttpStatusCode.OK, "{\"data\":{}}"))))))
        {
            var r = await c.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Decryption operation failed: Vault Transit decrypt response did not contain a valid 'plaintext' property.");
        }

        // Decrypt malformed JSON
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.Method == HttpMethod.Get
                ? JsonResponse(HttpStatusCode.OK, kvRecordJson)
                : JsonResponse(HttpStatusCode.OK, "{bad-dec"))))))
        {
            var r = await c.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Decryption operation failed: Vault Transit decrypt response contained malformed JSON.");
        }
    }

    [Fact]
    public async Task Client_KeySerializationOptionalTimestampsAndStatusUpdate_PreservesFieldsAndRejectsUndefined()
    {
        var created = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var expires = created.AddDays(30);
        var preExistingRevoked = new DateTimeOffset(2026, 1, 10, 0, 0, 0, TimeSpan.Zero);
        var meta = new KeyMetadata(new KeyIdentifier("k-ts"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", created, expires, preExistingRevoked);

        string? capturedKvWriteBody = null;
        string? capturedUpdatedBody = null;
        var canonicalAad = HashiCorpVaultClient.BuildCanonicalAad(meta);
        var binding = HashiCorpVaultClient.ComputeEnvelopeBindingBase64(new byte[32], canonicalAad);

        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler(async (req, ct) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path.Contains("/transit/encrypt/", StringComparison.Ordinal))
            {
                return JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:ok\"}}");
            }

            if (req.Method == HttpMethod.Post)
            {
                var raw = await req.Content!.ReadAsStringAsync(ct);
                if (capturedKvWriteBody is null)
                {
                    capturedKvWriteBody = raw;
                }
                else
                {
                    capturedUpdatedBody = raw;
                }

                return JsonResponse(HttpStatusCode.OK, "{}");
            }

            return JsonResponse(HttpStatusCode.OK, capturedKvWriteBody!.Replace("{\"data\":", "{\"data\":{\"data\":", StringComparison.Ordinal) + "}");
        }))))
        {
            var writeRes = await c.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, new byte[32], CancellationToken.None);
            writeRes.IsSuccess.Should().BeTrue();

            using var writeDoc = JsonDocument.Parse(capturedKvWriteBody!);
            var inner = writeDoc.RootElement.GetProperty("data");
            inner.GetProperty("created_at").GetString().Should().Be(created.ToString("O"));
            inner.GetProperty("expires_at").GetString().Should().Be(expires.ToString("O"));
            inner.GetProperty("revoked_at").GetString().Should().Be(preExistingRevoked.ToString("O"));

            // Undefined status rejected with exact error
            var badStat = await c.UpdateKeyStatusAsync(meta.KeyId, meta.Version, (KeyStatus)999, CancellationToken.None);
            badStat.IsFailure.Should().BeTrue();
            badStat.Error.Code.Should().Be("Security.PolicyViolation");
            badStat.Error.Description.Should().Be("Security policy 'InvalidKeyStatus' violation: Undefined key status value '999'.");

            // Revoke preserves existing RevokedAtUtc rather than overwriting with UtcNow
            var revRes = await c.UpdateKeyStatusAsync(meta.KeyId, meta.Version, KeyStatus.Revoked, CancellationToken.None);
            revRes.IsSuccess.Should().BeTrue();
            using var updDoc = JsonDocument.Parse(capturedUpdatedBody!);
            updDoc.RootElement.GetProperty("data").GetProperty("revoked_at").GetString().Should().Be(preExistingRevoked.ToString("O"));
        }
    }

    [Fact]
    public async Task Client_ListingAndRecordParsingEdgeCases_EnforceStrictValidation()
    {
        // 1. Non-object data in list response does NOT throw (tests && vs || in ExtractListedKeys)
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":[\"not-an-object\"]}"))))))
        {
            var r = await c.ListKeyMetadataAsync(null, CancellationToken.None);
            r.IsSuccess.Should().BeTrue();
            r.Value.Should().BeEmpty();
        }

        // 2. Whitespace entry skipped and boundary slashIndex==0 ("/v1") rejected, "k/v" rejected
        foreach (var badEntry in new[] { "/v1", "k/v" })
        {
            using var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
                Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"  \",\"" + badEntry + "\"]}}")))));
            var r = await c.ListKeyMetadataAsync(null, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Contain(badEntry);
        }

        // 3. Valid direct entry "k/v1" (slashIndex = 1 < raw.Length - 2 = 2) with missing expires_at succeeds, lowercase purpose/status rejected
        var created = DateTimeOffset.UtcNow;
        var validRecordNoExpires = "{\"data\":{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"AAAA\",\"key_id\":\"k\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"" + created.ToString("O") + "\"}}}";
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.RequestUri!.Query.Contains("list=true", StringComparison.Ordinal)
                ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"  \",\"k/v1\"]}}")
                : JsonResponse(HttpStatusCode.OK, validRecordNoExpires))))))
        {
            var r = await c.ListKeyMetadataAsync(null, CancellationToken.None);
            r.IsSuccess.Should().BeTrue();
            r.Value.Should().HaveCount(1);
            r.Value[0].ExpiresAtUtc.Should().BeNull();
        }

        // Lowercase purpose rejected (ignoreCase: false)
        var lowerPurpose = validRecordNoExpires.Replace("\"Encryption\"", "\"encryption\"", StringComparison.Ordinal);
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.RequestUri!.Query.Contains("list=true", StringComparison.Ordinal)
                ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"k/v1\"]}}")
                : JsonResponse(HttpStatusCode.OK, lowerPurpose))))))
        {
            var r = await c.ListKeyMetadataAsync(null, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Vault KV key record is missing or has an invalid 'purpose' metadata field.");
        }

        // Lowercase status rejected (ignoreCase: false)
        var lowerStatus = validRecordNoExpires.Replace("\"Active\"", "\"active\"", StringComparison.Ordinal);
        using (var c = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.RequestUri!.Query.Contains("list=true", StringComparison.Ordinal)
                ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"k/v1\"]}}")
                : JsonResponse(HttpStatusCode.OK, lowerStatus))))))
        {
            var r = await c.ListKeyMetadataAsync(null, CancellationToken.None);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Be("Vault KV key record is missing or has an invalid 'status' metadata field.");
        }
    }

    [Fact]
    public async Task Round2_PathValidatorNormalizerAndExtensions_KillRemainingEdgeMutants()
    {
        // VaultPathValidator L154 & L182
        var nullMountEx = Assert.Throws<ArgumentNullException>(() => VaultPathValidator.ValidateMountPath(null!, "mount"));
        nullMountEx.ParamName.Should().Be("mount");
        var emptyMountEx = Assert.Throws<ArgumentException>(() => VaultPathValidator.ValidateMountPath(string.Empty, "mount"));
        emptyMountEx.Message.Should().NotContain("invalid characters");
        VaultPathValidator.ValidateSecretPathPrefix("a", "p");

        // VaultIdentifierNormalizer L29 (a, z, 0, 9), L37 (A!B), L46 (a-!)
        VaultIdentifierNormalizer.NormalizeSegment("A_z").Should().StartWith("a-z--");
        VaultIdentifierNormalizer.NormalizeSegment("A_0").Should().StartWith("a-0--");
        VaultIdentifierNormalizer.NormalizeSegment("A_9").Should().StartWith("a-9--");
        VaultIdentifierNormalizer.NormalizeSegment("A!B").Should().StartWith("a-b--");
        VaultIdentifierNormalizer.NormalizeSegment("a-!").Should().MatchRegex("^a--[0-9a-f]{12}$");

        // HashiCorpVaultSecurityExtensions L38 & L39 ParamName
        var services = new ServiceCollection();
        var svcEx = Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddHashiCorpVaultSecurity(null!));
        svcEx.ParamName.Should().Be("services");
        var cfgEx = Assert.Throws<ArgumentNullException>(() => services.AddHashiCorpVaultSecurity(null!));
        cfgEx.ParamName.Should().Be("configure");

        // KeyStore validation bypass + ZeroMemory on WriteKeyData + ObjectDisposedException.ObjectName
        var stubClient = new StubVaultClient();
        var ksStub = new HashiCorpVaultKeyStore(stubClient);
        var badKey = new KeyIdentifier("bad/key");
        using (var k = new CryptographicKey(new KeyMetadata(badKey, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES", DateTimeOffset.UtcNow), SecretBuffer.FromSpan(new byte[32])))
        {
            var saveBad = await ksStub.SaveKeyAsync(k);
            saveBad.IsFailure.Should().BeTrue();
        }
        var getBad = await ksStub.GetKeyAsync(badKey, new KeyVersion(1));
        getBad.IsFailure.Should().BeTrue();
        stubClient.WriteKeyCalls.Should().Be(0);
        stubClient.ReadKeyCalls.Should().Be(0);

        byte[] inputDek = new byte[32];
        RandomNumberGenerator.Fill(inputDek);
        using (var validKey = new CryptographicKey(new KeyMetadata(new KeyIdentifier("good-k"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES", DateTimeOffset.UtcNow), SecretBuffer.FromSpan(inputDek)))
        {
            (await ksStub.SaveKeyAsync(validKey)).IsSuccess.Should().BeTrue();
        }
        stubClient.LastWrittenKeyBytes.Should().NotBeNull();
        stubClient.LastWrittenKeyBytes!.Should().AllBeEquivalentTo((byte)0);

        // Owned KeyStore / SecretStore Dispose propagates to internal _vaultClient & checks ObjectName
        var dummyHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.NotFound, "{}")));
        var ownedKs = new HashiCorpVaultKeyStore(Options.Create(CreateTokenOptions(dummyHandler)));
        var ksClientField = typeof(HashiCorpVaultKeyStore).GetField("_vaultClient", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var innerKsClient = (IDisposable)ksClientField.GetValue(ownedKs)!;
        var innerClientDisposedField = innerKsClient.GetType().GetField("_disposed", BindingFlags.Instance | BindingFlags.NonPublic)!;
        ownedKs.Dispose();
        ((int)innerClientDisposedField.GetValue(innerKsClient)!).Should().Be(1);
        ownedKs.Dispose();
        var ksEx1 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedKs.GetKeyAsync(new KeyIdentifier("k"), new KeyVersion(1)).AsTask());
        ksEx1.ObjectName.Should().Contain("HashiCorpVaultKeyStore");
        var ksEx2 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedKs.ListMetadataAsync().AsTask());
        ksEx2.ObjectName.Should().Contain("HashiCorpVaultKeyStore");
        var ksEx3 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedKs.UpdateStatusAsync(new KeyIdentifier("k"), new KeyVersion(1), KeyStatus.Retired).AsTask());
        ksEx3.ObjectName.Should().Contain("HashiCorpVaultKeyStore");

        var ownedSs = new HashiCorpVaultSecretStore(Options.Create(CreateTokenOptions(dummyHandler)));
        var ssClientField = typeof(HashiCorpVaultSecretStore).GetField("_vaultClient", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var innerSsClient = (IDisposable)ssClientField.GetValue(ownedSs)!;
        ownedSs.Dispose();
        ((int)innerClientDisposedField.GetValue(innerSsClient)!).Should().Be(1);
        ownedSs.Dispose();
        var ssEx1 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedSs.GetSecretAsync("a").AsTask());
        ssEx1.ObjectName.Should().Contain("HashiCorpVaultSecretStore");
        var ssEx2 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedSs.SetSecretAsync("a", "b").AsTask());
        ssEx2.ObjectName.Should().Contain("HashiCorpVaultSecretStore");
    }

    [Fact]
    public async Task Round2_ClientDisposeAuthLockExpiryZeroMemoryAndEdges_KillRemainingMutants()
    {
        // 1. Owned HttpClient + _authLock disposal + double dispose
        var ownedClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200/proxy"),
            Token = "hvs.owned"
        });
        var authLockField = typeof(HashiCorpVaultClient).GetField("_authLock", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var httpClientField = typeof(HashiCorpVaultClient).GetField("_httpClient", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var authLock = (SemaphoreSlim)authLockField.GetValue(ownedClient)!;
        var ownedHttp = (HttpClient)httpClientField.GetValue(ownedClient)!;
        ownedHttp.BaseAddress!.AbsoluteUri.Should().Be("https://vault.example:8200/proxy/");
        ownedClient.Dispose();
        Assert.Throws<ObjectDisposedException>(() => authLock.Wait(0));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedHttp.GetAsync("v1/test"));
        ownedClient.Dispose();

        // 2. EnsureTrailingSlash with non-owned HttpClient WITHOUT BaseAddress + subpath "/proxy"
        using var extHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(JsonResponse(HttpStatusCode.OK, "{}")));
        using var extHttp = new HttpClient(extHandler);
        using var subClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200/proxy"),
            Token = "hvs.sub",
            HttpClient = extHttp
        });
        extHttp.BaseAddress!.AbsoluteUri.Should().Be("https://vault.example:8200/proxy/");

        // 3. ThrowIfDisposed on ALL client methods BEFORE EnsureTokenAsync (bad paths/status) + ListKeyMetadata ObjectName
        var badEx1 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.ReadKvSecretAsync("///", CancellationToken.None).AsTask());
        badEx1.ObjectName.Should().Contain("HashiCorpVaultClient");
        var badEx2 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.WriteKvSecretAsync("///", "v", CancellationToken.None).AsTask());
        badEx2.ObjectName.Should().Contain("HashiCorpVaultClient");
        var meta = new KeyMetadata(new KeyIdentifier("///"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES", DateTimeOffset.UtcNow);
        var badEx3 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.WriteKeyDataAsync(meta.KeyId, meta.Version, meta, new byte[16], CancellationToken.None).AsTask());
        badEx3.ObjectName.Should().Contain("HashiCorpVaultClient");
        var badEx4 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.ReadKeyDataAsync(meta.KeyId, meta.Version, CancellationToken.None).AsTask());
        badEx4.ObjectName.Should().Contain("HashiCorpVaultClient");
        var badEx5 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.UpdateKeyStatusAsync(meta.KeyId, meta.Version, (KeyStatus)999, CancellationToken.None).AsTask());
        badEx5.ObjectName.Should().Contain("HashiCorpVaultClient");
        var badEx6 = await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedClient.ListKeyMetadataAsync(null, CancellationToken.None).AsTask());
        badEx6.ObjectName.Should().Contain("HashiCorpVaultClient");

        // 4. AppRole token expiry re-login + L251 fast-path without _authLock + L285 message
        var loginCount = 0;
        var buffers = new List<byte[]>();
        var bacField = typeof(ByteArrayContent).GetFields(BindingFlags.Instance | BindingFlags.NonPublic);
        var byteArrayField = Array.Find(bacField, f => f.FieldType == typeof(byte[]));
        var keyMeta = new KeyMetadata(new KeyIdentifier("zk"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var appHandler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.Content is ByteArrayContent bac && byteArrayField?.GetValue(bac) is byte[] rawBuf)
            {
                buffers.Add(rawBuf);
            }

            if (req.RequestUri!.AbsolutePath.EndsWith("/login", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref loginCount);
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"auth\":{\"client_token\":\"hvs.fresh\",\"lease_duration\":120}}"));
            }

            if (req.RequestUri.AbsolutePath.Contains("/transit/encrypt/", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"ciphertext\":\"vault:v1:abc\"}}"));
            }

            if (req.RequestUri.AbsolutePath.Contains("/transit/decrypt/", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"plaintext\":\"" + Convert.ToBase64String(new byte[32]) + "\"}}"));
            }

            if (req.Method == HttpMethod.Get && req.RequestUri.AbsolutePath.Contains("/keys/zk/v1", StringComparison.Ordinal))
            {
                var aad = HashiCorpVaultClient.BuildCanonicalAad(keyMeta);
                var bind = HashiCorpVaultClient.ComputeEnvelopeBindingBase64(new byte[32], aad);
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"" + bind + "\",\"key_id\":\"zk\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"" + keyMeta.CreatedAtUtc.ToString("O") + "\"}}}"));
            }

            if (req.Method == HttpMethod.Post)
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{}"));
            }

            return Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":{\"data\":{\"value\":\"ok\"}}}"));
        });

        using var appClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r1",
            SecretId = "s1",
            HttpClient = new HttpClient(appHandler) { BaseAddress = new Uri("https://vault.example:8200/") }
        });

        (await appClient.ReadKvSecretAsync("sec", CancellationToken.None)).IsSuccess.Should().BeTrue();
        loginCount.Should().Be(1);

        // Hold _authLock while token is valid -> proves L251 fast-path returns WITHOUT entering _authLock!
        var appLock = (SemaphoreSlim)authLockField.GetValue(appClient)!;
        await appLock.WaitAsync();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
            (await appClient.ReadKvSecretAsync("sec", cts.Token)).IsSuccess.Should().BeTrue();
        }
        finally
        {
            appLock.Release();
        }

        // Simulate expired token -> cached is not null && UtcNow >= _tokenExpiresAtUtc MUST trigger 2nd login!
        var expField = typeof(HashiCorpVaultClient).GetField("_tokenExpiresAtUtc", BindingFlags.Instance | BindingFlags.NonPublic)!;
        expField.SetValue(appClient, DateTimeOffset.UtcNow.AddSeconds(-10));
        (await appClient.ReadKvSecretAsync("sec", CancellationToken.None)).IsSuccess.Should().BeTrue();
        loginCount.Should().Be(2);

        // Exercise WriteKvSecret, WriteKeyData, ReadKeyData ZeroMemory of request jsonBytes via ByteArrayContent buffer
        (await appClient.WriteKvSecretAsync("sec", "top-secret-payload", CancellationToken.None)).IsSuccess.Should().BeTrue();
        (await appClient.WriteKeyDataAsync(keyMeta.KeyId, keyMeta.Version, keyMeta, new byte[32], CancellationToken.None)).IsSuccess.Should().BeTrue();
        (await appClient.ReadKeyDataAsync(keyMeta.KeyId, keyMeta.Version, CancellationToken.None)).IsSuccess.Should().BeTrue();

        buffers.Count.Should().BeGreaterThanOrEqualTo(5);
        foreach (var buf in buffers)
        {
            buf.Should().AllBeEquivalentTo((byte)0);
        }

        // 5. AppRole oversized login response exact error description (kills L285)
        var bigAppHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedHttpContent(new byte[HashiCorpVaultClient.MaxResponseBytes + 1], setContentLength: true)
        }));
        using var bigAppClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example:8200"),
            RoleId = "r",
            SecretId = "s",
            HttpClient = new HttpClient(bigAppHandler) { BaseAddress = new Uri("https://vault.example:8200/") }
        });
        var bigEx = await Assert.ThrowsAsync<InvalidOperationException>(() => bigAppClient.ReadKvSecretAsync("sec", CancellationToken.None).AsTask());
        bigEx.Message.Should().StartWith("HashiCorp Vault HTTP response Content-Length");

        // 6. ReadKvSecretAsync with {"data": "str"} (kills L390)
        using var strDataClient = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(JsonResponse(HttpStatusCode.OK, "{\"data\":\"not-an-object\"}")))));
        var strDataRes = await strDataClient.ReadKvSecretAsync("s1", CancellationToken.None);
        strDataRes.IsFailure.Should().BeTrue();
        strDataRes.Error.Code.Should().Be("Security.SecretNotFound");

        // 7. expires_at non-null parsed cleanly (kills L1144)
        var created = DateTimeOffset.UtcNow;
        var expectedExp = new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var recordWithExpires = "{\"data\":{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"envelope_binding\":\"AAAA\",\"key_id\":\"k\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"" + created.ToString("O") + "\",\"expires_at\":\"" + expectedExp.ToString("O") + "\"}}}";
        using var expClient = new HashiCorpVaultClient(CreateTokenOptions(new StubHttpMessageHandler((req, _) =>
            Task.FromResult(req.RequestUri!.Query.Contains("list=true", StringComparison.Ordinal)
                ? JsonResponse(HttpStatusCode.OK, "{\"data\":{\"keys\":[\"k/v1\"]}}")
                : JsonResponse(HttpStatusCode.OK, recordWithExpires)))));
        var listedExp = await expClient.ListKeyMetadataAsync(null, CancellationToken.None);
        listedExp.IsSuccess.Should().BeTrue();
        listedExp.Value[0].ExpiresAtUtc.Should().Be(expectedExp);
    }
}
