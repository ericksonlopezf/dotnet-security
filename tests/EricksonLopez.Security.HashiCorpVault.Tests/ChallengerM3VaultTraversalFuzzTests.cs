// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Tests;

using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.HashiCorpVault.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class ChallengerM3VaultTraversalFuzzTests
{
    private sealed class CountingTrapHttpMessageHandler : HttpMessageHandler
    {
        private int _requestCount;
        private Uri? _lastRequestedUri;

        public int RequestCount => Volatile.Read(ref _requestCount);
        public Uri? LastRequestedUri => _lastRequestedUri;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requestCount);
            _lastRequestedUri = request.RequestUri;
            throw new InvalidOperationException($"Adversarial trap triggered: Network I/O was initiated for path '{request.RequestUri}'!");
        }
    }

    public static readonly TheoryData<string, string> MaliciousTraversalPayloads = new()
    {
        { "../../sys/seal", "directory traversal prefix" },
        { "../../../sys/seal", "deep directory traversal prefix" },
        { "..\\sys\\seal", "windows backslash traversal" },
        { "..\\..\\sys\\seal", "deep windows backslash traversal" },
        { "/sys/seal", "leading forward slash" },
        { "\\sys\\seal", "leading backward slash" },
        { ".", "current directory dot" },
        { "..", "parent directory dot dot" },
        { "../", "traversal with trailing slash" },
        { "..\\", "traversal with trailing backslash" },
        { "a/../b", "mid-path traversal segment" },
        { "a/..\\b", "mid-path backslash traversal segment" },
        { "a/../../b", "mid-path multi-traversal segment" },
        { "foo/.", "trailing dot segment" },
        { "foo/..", "trailing dot dot segment" },
        { "....//", "multi-dot consecutive slashes" },
        { "//sys/seal", "consecutive leading slashes" },
        { "sys//seal", "consecutive inner slashes" },
        { "sys/seal/", "trailing slash" },
        { "sys/seal\\", "trailing backslash" },
        { "%2e%2e%2f", "single url-encoded ../" },
        { "%252e%252e%252f", "double url-encoded ../" },
        { "%2e%2e/sys/seal", "url-encoded dots with plain slash" },
        { "%2e%2e\\sys\\seal", "url-encoded dots with plain backslash" },
        { "sys/%2e%2e/seal", "url-encoded mid-path traversal" },
        { "sys/%252e%252e/seal", "double url-encoded mid-path traversal" },
        { "%2e%2e", "url-encoded .." },
        { "%252e%252e", "double url-encoded .." },
        { "sys%2fseal", "url-encoded slash" },
        { "sys%252fseal", "double url-encoded slash" },
        { "%00", "url-encoded null byte" },
        { "%20", "url-encoded space" },
        { "%0a", "url-encoded newline" },
        { "%0d", "url-encoded carriage return" },
        { ".env", "hidden dot-env file" },
        { ".hidden", "hidden dotfile" },
        { "path/.hidden", "hidden subpath dotfile" },
        { "path/..hidden", "hidden double-dot file" },
        { ".gitignore", "hidden gitignore" },
        { "keys/.key", "hidden key segment" },
        { "a/.b/c", "hidden mid-path directory" },
        { "secret\0", "trailing null byte" },
        { "\0secret", "leading null byte" },
        { "sec\0ret", "embedded null byte" },
        { "path/\0/secret", "segment null byte" },
        { "sys/seal\0.txt", "extension truncation null byte" },
        { "?secret=1", "leading query string" },
        { "secret?param=val", "embedded query string" },
        { "path/to/secret?debug=true", "nested query string" },
        { "?", "bare question mark" },
        { "keys/k1?v=1", "key version query parameter" },
        { "#frag", "leading uri fragment" },
        { "secret#frag", "embedded uri fragment" },
        { "path/to/secret#fragment", "nested uri fragment" },
        { "#", "bare hash symbol" },
        { " secret", "leading space" },
        { "secret ", "trailing space" },
        { "sec ret", "embedded space" },
        { "foo /bar", "space before slash" },
        { "foo/ bar", "space after slash" },
        { "foo/bar ", "trailing segment space" },
        { "\r", "carriage return" },
        { "\n", "newline" },
        { "\t", "horizontal tab" },
        { "\b", "backspace" },
        { "\f", "form feed" },
        { "secret\n", "trailing newline" },
        { "sec\r\nret", "embedded crlf" },
        { "\u0001secret", "soh control character" },
        { "secret\u001f", "us control character" },
        { "sys/\u007f/seal", "del control character" }
    };

    [Theory]
    [MemberData(nameof(MaliciousTraversalPayloads))]
    public void VaultPathValidator_ValidateSecretName_RejectsAllMaliciousPayloads(string payload, string description)
    {
        var result = VaultPathValidator.ValidateSecretName(payload);

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail validation");
        if (string.IsNullOrWhiteSpace(payload))
        {
            result.Error.Code.Should().BeOneOf(["Security.PolicyViolation", "Security.SecretNotFound"],
                $"Payload '{payload}' ({description}) must fail closed before network I/O");
        }
        else
        {
            result.Error.Code.Should().Be("Security.PolicyViolation",
                $"Payload '{payload}' ({description}) must be rejected with Security.PolicyViolation");
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void VaultPathValidator_ValidateSecretName_FailsClosedOnEmptyOrWhitespace(string emptyPayload)
    {
        var result = VaultPathValidator.ValidateSecretName(emptyPayload);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.SecretNotFound");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void KeyIdentifier_Constructor_FailsClosedWithArgumentExceptionOnEmptyOrWhitespace(string emptyPayload)
    {
        Assert.ThrowsAny<ArgumentException>(() => new KeyIdentifier(emptyPayload));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("mount/path")]
    [InlineData("mount.path")]
    [InlineData("mount%20")]
    [InlineData("../mount")]
    [InlineData("mount\\path")]
    [InlineData("mount?a=b")]
    [InlineData("mount#frag")]
    public void VaultPathValidator_ValidateMountPath_ThrowsArgumentExceptionOnInvalidMount(string? invalidMount)
    {
        Assert.ThrowsAny<ArgumentException>(() => VaultPathValidator.ValidateMountPath(invalidMount!, "kvMountPath"));
    }

    [Theory]
    [InlineData("../sys")]
    [InlineData("../../sys/seal")]
    [InlineData("/leading-slash")]
    [InlineData("/")]
    [InlineData("app//double/")]
    [InlineData("   ")]
    [InlineData("app%2e%2e/")]
    [InlineData("app?query=1")]
    public void HashiCorpVaultClient_InvalidMountsPrefixOrNamespace_ThrowArgumentExceptionAtConstruction(string badPrefix)
    {
        Assert.ThrowsAny<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "s.token",
            SecretPathPrefix = badPrefix
        }));

        Assert.ThrowsAny<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "s.token",
            KvMountPath = "../sys"
        }));

        Assert.ThrowsAny<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "s.token",
            TransitMountPath = "../sys"
        }));

        Assert.ThrowsAny<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "s.token",
            TransitKeyName = "../seal"
        }));

        Assert.ThrowsAny<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "s.token",
            Namespace = "finance\r\nX-Vault-Token: attacker"
        }));
    }

    [Fact]
    public void HashiCorpVaultClient_EnforcesHttpsByDefault_AndRestrictsInsecureOptInToLoopbackOnly()
    {
        // Cleartext HTTP rejected by default even on loopback
        Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("http://127.0.0.1:8200/"),
            Token = "s.token"
        }));

        // Cleartext HTTP rejected on remote host EVEN when AllowInsecureHttpForLocalTesting = true
        Assert.Throws<ArgumentException>(() => new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("http://vault.example.com:8200/"),
            Token = "s.token",
            AllowInsecureHttpForLocalTesting = true
        }));

        // Loopback HTTP allowed ONLY when AllowInsecureHttpForLocalTesting = true
        using var localClient = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("http://127.0.0.1:8200/"),
            Token = "s.token",
            AllowInsecureHttpForLocalTesting = true
        });
        localClient.Should().NotBeNull();
    }

    [Fact]
    public async Task HashiCorpVaultClient_OversizedHttpResponse_FailsClosedWithPayloadTooLarge()
    {
        var oversizedBody = new string('A', HashiCorpVaultClient.MaxResponseBytes + 128);
        using var httpClient = new HttpClient(new OversizedResponseHandler(oversizedBody))
        {
            BaseAddress = new Uri("https://vault.example.com:8200/")
        };

        using var client = new HashiCorpVaultClient(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200/"),
            Token = "s.token",
            HttpClient = httpClient
        });

        var kvRes = await client.ReadKvSecretAsync("valid-secret", CancellationToken.None);
        kvRes.IsFailure.Should().BeTrue();
        kvRes.Error.Code.Should().Be("Security.PayloadTooLarge");

        var keyRes = await client.ReadKeyDataAsync(new KeyIdentifier("valid-key"), KeyVersion.Initial, CancellationToken.None);
        keyRes.IsFailure.Should().BeTrue();
        keyRes.Error.Code.Should().Be("Security.PayloadTooLarge");
    }

    private sealed class OversizedResponseHandler : HttpMessageHandler
    {
        private readonly string _body;

        public OversizedResponseHandler(string body) => _body = body;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new StreamContent(new System.IO.MemoryStream(System.Text.Encoding.UTF8.GetBytes(_body)));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    [Theory]
    [MemberData(nameof(MaliciousTraversalPayloads))]
    public async Task HashiCorpVaultSecretStore_GetSecretAsync_FailsClosedBeforeAnyNetworkIo(string payload, string description)
    {
        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var secretStore = new HashiCorpVaultSecretStore(options);
        var result = await secretStore.GetSecretAsync(payload);

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail closed");
        if (string.IsNullOrWhiteSpace(payload))
        {
            result.Error.Code.Should().BeOneOf(["Security.PolicyViolation", "Security.SecretNotFound"]);
        }
        else
        {
            result.Error.Code.Should().Be("Security.PolicyViolation");
        }

        handler.RequestCount.Should().Be(0, $"No network I/O should occur for payload '{payload}' ({description})");
    }

    [Theory]
    [MemberData(nameof(MaliciousTraversalPayloads))]
    public async Task HashiCorpVaultSecretStore_SetSecretAsync_FailsClosedBeforeAnyNetworkIo(string payload, string description)
    {
        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var secretStore = new HashiCorpVaultSecretStore(options);
        var result = await secretStore.SetSecretAsync(payload, "malicious-test-value");

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail closed");
        if (string.IsNullOrWhiteSpace(payload))
        {
            result.Error.Code.Should().BeOneOf(["Security.PolicyViolation", "Security.SecretNotFound"]);
        }
        else
        {
            result.Error.Code.Should().Be("Security.PolicyViolation");
        }

        handler.RequestCount.Should().Be(0, $"No network I/O should occur for payload '{payload}' ({description})");
    }

    public static readonly TheoryData<string, string> KeyStoreRejectionPayloads = new()
    {
        { "../../sys/seal", "directory traversal prefix" },
        { "../../../sys/seal", "deep directory traversal prefix" },
        { "..\\sys\\seal", "windows backslash traversal" },
        { "..\\..\\sys\\seal", "deep windows backslash traversal" },
        { "/sys/seal", "leading forward slash" },
        { "\\sys\\seal", "leading backward slash" },
        { ".", "current directory dot" },
        { "..", "parent directory dot dot" },
        { "../", "traversal with trailing slash" },
        { "..\\", "traversal with trailing backslash" },
        { "a/../b", "mid-path traversal segment" },
        { "a/..\\b", "mid-path backslash traversal segment" },
        { "a/../../b", "mid-path multi-traversal segment" },
        { "foo/.", "trailing dot segment" },
        { "foo/..", "trailing dot dot segment" },
        { "....//", "multi-dot consecutive slashes" },
        { "//sys/seal", "consecutive leading slashes" },
        { "sys//seal", "consecutive inner slashes" },
        { "sys/seal/", "trailing slash" },
        { "sys/seal\\", "trailing backslash" },
        { "%2e%2e%2f", "single url-encoded ../" },
        { "%252e%252e%252f", "double url-encoded ../" },
        { "%2e%2e/sys/seal", "url-encoded dots with plain slash" },
        { "%2e%2e\\sys\\seal", "url-encoded dots with plain backslash" },
        { "sys/%2e%2e/seal", "url-encoded mid-path traversal" },
        { "sys/%252e%252e/seal", "double url-encoded mid-path traversal" },
        { "%2e%2e", "url-encoded .." },
        { "%252e%252e", "double url-encoded .." },
        { "sys%2fseal", "url-encoded slash" },
        { "sys%252fseal", "double url-encoded slash" },
        { "%00", "url-encoded null byte" },
        { "%20", "url-encoded space" },
        { "%0a", "url-encoded newline" },
        { "%0d", "url-encoded carriage return" },
        { ".env", "hidden dot-env file" },
        { ".hidden", "hidden dotfile" },
        { ".gitignore", "hidden gitignore" },
        { "..hidden", "hidden double-dot file" },
        { "path/.hidden", "hidden subpath dotfile" },
        { "keys/.key", "hidden key segment" },
        { "a/.b/c", "hidden mid-path directory" },
        { "secret\0", "trailing null byte" },
        { "\0secret", "leading null byte" },
        { "sec\0ret", "embedded null byte" },
        { "path/\0/secret", "segment null byte" },
        { "sys/seal\0.txt", "extension truncation null byte" },
        { "?secret=1", "leading query string" },
        { "secret?param=val", "embedded query string" },
        { "path/to/secret?debug=true", "nested query string" },
        { "?", "bare question mark" },
        { "keys/k1?v=1", "key version query parameter" },
        { "#frag", "leading uri fragment" },
        { "secret#frag", "embedded uri fragment" },
        { "path/to/secret#fragment", "nested uri fragment" },
        { "#", "bare hash symbol" },
        { "sec ret", "embedded space" },
        { "foo /bar", "space before slash" },
        { "foo/ bar", "space after slash" },
        { "\u0001secret", "soh control character" },
        { "secret\u001f", "us control character" },
        { "sys/\u007f/seal", "del control character" }
    };

    [Theory]
    [MemberData(nameof(KeyStoreRejectionPayloads))]
    public async Task HashiCorpVaultKeyStore_GetKeyAsync_FailsClosedBeforeAnyNetworkIo(string payload, string description)
    {
        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var keyStore = new HashiCorpVaultKeyStore(options);

        KeyIdentifier keyId;
        try
        {
            keyId = new KeyIdentifier(payload);
        }
        catch (ArgumentException)
        {
            handler.RequestCount.Should().Be(0);
            return;
        }

        var result = await keyStore.GetKeyAsync(keyId, KeyVersion.Initial);

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail closed");
        result.Error.Code.Should().Be("Security.PolicyViolation");
        handler.RequestCount.Should().Be(0, $"No network I/O should occur for payload '{payload}' ({description})");
    }

    [Theory]
    [MemberData(nameof(KeyStoreRejectionPayloads))]
    public async Task HashiCorpVaultKeyStore_SaveKeyAsync_FailsClosedBeforeAnyNetworkIo(string payload, string description)
    {
        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var keyStore = new HashiCorpVaultKeyStore(options);

        KeyIdentifier keyId;
        try
        {
            keyId = new KeyIdentifier(payload);
        }
        catch (ArgumentException)
        {
            handler.RequestCount.Should().Be(0);
            return;
        }

        var rawKey = new byte[32];
        Random.Shared.NextBytes(rawKey);
        var meta = new KeyMetadata(keyId, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        using var cryptoKey = new CryptographicKey(meta, SecretBuffer.FromSpan(rawKey));

        var result = await keyStore.SaveKeyAsync(cryptoKey);

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail closed");
        result.Error.Code.Should().Be("Security.PolicyViolation");
        handler.RequestCount.Should().Be(0, $"No network I/O should occur for payload '{payload}' ({description})");
    }

    [Theory]
    [MemberData(nameof(KeyStoreRejectionPayloads))]
    public async Task HashiCorpVaultKeyStore_UpdateStatusAsync_FailsClosedBeforeAnyNetworkIo(string payload, string description)
    {
        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var keyStore = new HashiCorpVaultKeyStore(options);

        KeyIdentifier keyId;
        try
        {
            keyId = new KeyIdentifier(payload);
        }
        catch (ArgumentException)
        {
            handler.RequestCount.Should().Be(0);
            return;
        }

        var result = await keyStore.UpdateStatusAsync(keyId, KeyVersion.Initial, KeyStatus.Retired);

        result.IsFailure.Should().BeTrue($"Payload '{payload}' ({description}) must fail closed");
        result.Error.Code.Should().Be("Security.PolicyViolation");
        handler.RequestCount.Should().Be(0, $"No network I/O should occur for payload '{payload}' ({description})");
    }

    [Theory]
    [InlineData(".env")]
    [InlineData(".hidden")]
    [InlineData(".gitignore")]
    [InlineData("..hidden")]
    public async Task AdversarialProof_ValidateKeyIdentifier_RejectsDotPrefixedHiddenFilesBeforeNetworkIo(string hiddenFilePayload)
    {
        var keyId = new KeyIdentifier(hiddenFilePayload);

        var valResult = VaultPathValidator.ValidateKeyIdentifier(keyId);
        valResult.IsFailure.Should().BeTrue();
        valResult.Error.Code.Should().Be("Security.PolicyViolation");

        var handler = new CountingTrapHttpMessageHandler();
        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://vault.example.com:8200")
        };
        var options = Options.Create(new HashiCorpVaultOptions
        {
            VaultUrl = new Uri("https://vault.example.com:8200"),
            Token = "test-token",
            HttpClient = httpClient
        });

        using var keyStore = new HashiCorpVaultKeyStore(options);

        var result = await keyStore.GetKeyAsync(keyId, KeyVersion.Initial);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        handler.RequestCount.Should().Be(0);
    }
}
