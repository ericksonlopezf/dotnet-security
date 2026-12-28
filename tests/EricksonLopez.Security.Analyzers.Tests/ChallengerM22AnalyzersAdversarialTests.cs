// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers.Tests;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xunit;

public sealed class ChallengerM22AnalyzersAdversarialTests
{
    private static async Task<ImmutableArray<Diagnostic>> RunAnalyzerAsync(
        DiagnosticAnalyzer analyzer,
        string sourceCode)
    {
        var syntaxTree = CSharpSyntaxTree.ParseText(sourceCode);

        var references = new List<MetadataReference>
        {
            MetadataReference.CreateFromFile(typeof(object).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Console).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Enumerable).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(MemoryExtensions).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(ValueTask).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Encoding).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Activity).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Trace).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(MD5).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(DES).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Aes).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(AesGcm).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Rfc2898DeriveBytes).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(SHA256).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(HMACMD5).Assembly.Location),
        };

        var runtimeAssembly = Assembly.Load("System.Runtime");
        if (runtimeAssembly != null)
        {
            references.Add(MetadataReference.CreateFromFile(runtimeAssembly.Location));
        }

        var compilation = CSharpCompilation.Create(
            "ChallengerAnalyzersAssembly",
            new[] { syntaxTree },
            references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        var compilationWithAnalyzers = compilation.WithAnalyzers(ImmutableArray.Create(analyzer));
        return await compilationWithAnalyzers.GetAnalyzerDiagnosticsAsync();
    }

    [Fact]
    public async Task UndisposedSecretBufferAnalyzer_FlagsUndisposedDiscardedAndNonDisposableFields_ExemptsOwnershipTransfer()
    {
        var code = """
            namespace EricksonLopez.Security.Abstractions.Primitives
            {
                public interface ISecretBuffer : System.IDisposable
                {
                    int Length { get; }
                }
            }

            namespace EricksonLopez.Security.Memory
            {
                public sealed class SecretBuffer : EricksonLopez.Security.Abstractions.Primitives.ISecretBuffer
                {
                    public static readonly SecretBuffer Empty = new();
                    public int Length => 32;
                    public void Dispose() { }
                    public static SecretBuffer Create() => new();
                }
            }

            namespace EricksonLopez.Security.Abstractions.Keys
            {
                public sealed class CryptographicKey : System.IDisposable
                {
                    public CryptographicKey(EricksonLopez.Security.Abstractions.Primitives.ISecretBuffer buffer) { }
                    public void Dispose() { }
                }
            }

            namespace TestConsumer
            {
                using System;
                using EricksonLopez.Security.Abstractions.Keys;
                using EricksonLopez.Security.Abstractions.Primitives;
                using EricksonLopez.Security.Memory;

                public interface ITokenGenerator
                {
                    ISecretBuffer GenerateTokenSecretBuffer(int size);
                }

                // 1. Non-IDisposable class holding a SecretBuffer field & auto-property (2 FLAWS)
                public class LeakyFieldHolder
                {
                    private readonly SecretBuffer _leakedField = SecretBuffer.Create();
                    public ISecretBuffer LeakedProp { get; } = SecretBuffer.Create();
                }

                // 2. IDisposable class holding a SecretBuffer field (SAFE)
                public sealed class SafeFieldHolder : IDisposable
                {
                    private readonly SecretBuffer _owned;
                    public SafeFieldHolder()
                    {
                        var created = SecretBuffer.Create();
                        _owned = created;
                    }
                    public void Dispose() => _owned.Dispose();
                }

                public class Consumer
                {
                    // 3. Valid ownership-transfer return (SAFE — must NOT emit false positive)
                    public ISecretBuffer CreateForCaller()
                    {
                        var transferred = SecretBuffer.Create();
                        return transferred;
                    }

                    // 4. Valid constructor ownership transfer & explicit finally Dispose (SAFE)
                    public CryptographicKey WrapInKey()
                    {
                        var rawBuffer = SecretBuffer.Create();
                        var wrappedKey = new CryptographicKey(rawBuffer);
                        return wrappedKey;
                    }

                    public void ExplicitFinallyDispose()
                    {
                        var manualBuf = SecretBuffer.Create();
                        try
                        {
                            _ = manualBuf.Length;
                        }
                        finally
                        {
                            manualBuf.Dispose();
                        }
                    }

                    public void LeakyMethod(ITokenGenerator generator)
                    {
                        // 5. Three undisposed locals (3 FLAWS)
                        var concreteLeaked = SecretBuffer.Create();
                        var interfaceLeaked = generator.GenerateTokenSecretBuffer(32);
                        ISecretBuffer explicitLeaked = generator.GenerateTokenSecretBuffer(64);

                        // 6. Standalone & discarded creations (2 FLAWS)
                        SecretBuffer.Create();
                        _ = SecretBuffer.Create();

                        // 7. Properly scoped using declarations & Empty singleton (SAFE)
                        using var safeConcrete = SecretBuffer.Create();
                        using var safeInterface = generator.GenerateTokenSecretBuffer(32);
                        using (var safeBlock = SecretBuffer.Create())
                        {
                            _ = safeBlock.Length;
                        }
                        var emptyRef = SecretBuffer.Empty;
                    }
                }
            }
            """;

        var analyzer = new UndisposedSecretBufferAnalyzer();
        var diagnostics = await RunAnalyzerAsync(analyzer, code);

        diagnostics.Should().HaveCount(7,
            because: "2 non-IDisposable members + 3 undisposed locals + 2 discarded/standalone creations = 7 diagnostics; ownership transfers and using blocks must not be flagged");
        diagnostics.All(d => d.Id == DiagnosticIds.UndisposedSecretBuffer).Should().BeTrue();
        diagnostics.All(d => d.Severity == DiagnosticSeverity.Warning).Should().BeTrue();

        diagnostics.Any(d => d.GetMessage().Contains("_leakedField")).Should().BeTrue();
        diagnostics.Any(d => d.GetMessage().Contains("LeakedProp")).Should().BeTrue();
        diagnostics.Any(d => d.GetMessage().Contains("concreteLeaked")).Should().BeTrue();
        diagnostics.Any(d => d.GetMessage().Contains("interfaceLeaked")).Should().BeTrue();
        diagnostics.Any(d => d.GetMessage().Contains("explicitLeaked")).Should().BeTrue();

        diagnostics.All(d => !d.GetMessage().Contains("transferred")).Should().BeTrue();
        diagnostics.All(d => !d.GetMessage().Contains("rawBuffer")).Should().BeTrue();
        diagnostics.All(d => !d.GetMessage().Contains("manualBuf")).Should().BeTrue();
        diagnostics.All(d => !d.GetMessage().Contains("emptyRef")).Should().BeTrue();
    }

    [Fact]
    public async Task NonConstantTimeComparisonAnalyzer_DetectsAllEvasionVectors_ResistsWordBoundaryFalsePositives()
    {
        var code = """
            namespace TestConsumer
            {
                using System;
                using System.Collections.Generic;
                using System.Linq;
                using System.Security.Cryptography;

                public class AuthValidator
                {
                    private static string GetApiKey() => "secret";

                    public void Compare(
                        string secretToken, string inputVal,
                        string apiKey, string expectedApiKey,
                        string jkt, string ath,
                        byte[] hmacBytes, byte[] expectedHmac,
                        byte[] tag, byte[] otherBytes,
                        ReadOnlySpan<byte> macSpan, ReadOnlySpan<byte> inputSpan,
                        string[] keys,
                        object secretObj,
                        string filePath, string otherPath,
                        string stage, string machineName)
                    {
                        // 1. Binary == and != (3 FLAWS)
                        bool b1 = secretToken == inputVal;
                        bool b2 = apiKey != expectedApiKey;
                        bool b3 = tag == otherBytes;

                        // 2. Instance, static, and EqualityComparer/StringComparer 2nd-arg Equals (4 FLAWS)
                        bool b4 = secretToken.Equals(inputVal);
                        bool b5 = string.Equals(inputVal, expectedApiKey, StringComparison.Ordinal);
                        bool b6 = EqualityComparer<string>.Default.Equals(inputVal, secretToken);
                        bool b7 = StringComparer.Ordinal.Equals(inputVal, jkt);

                        // 3. Extension & static SequenceEqual + CompareOrdinal (3 FLAWS)
                        bool b8 = Enumerable.SequenceEqual(otherBytes, hmacBytes);
                        bool b9 = MemoryExtensions.SequenceEqual(inputSpan, macSpan);
                        int cmp = string.CompareOrdinal(ath, inputVal);

                        // 4. Pattern matching & switch (4 FLAWS)
                        bool p1 = apiKey is "expected_secret";
                        bool p2 = secretToken is not "expected_secret";
                        int swExpr = apiKey switch { "k1" => 1, _ => 0 };
                        switch (secretToken)
                        {
                            case "tok1":
                                break;
                        }

                        // 5. Method return, indexer, and cast expressions (3 FLAWS)
                        bool m1 = GetApiKey() == inputVal;
                        bool m2 = keys[0] == inputVal;
                        bool m3 = (string)secretObj == inputVal;

                        // 6. SAFE constant-time comparison & non-sensitive word boundaries ("path" != "ath", "stage" != "tag", "machine" != "mac")
                        bool safeConstTime = CryptographicOperations.FixedTimeEquals(hmacBytes, expectedHmac);
                        bool safeNullPattern = apiKey is null;
                        bool safePath = filePath == otherPath;
                        bool safeStage = stage == "production";
                        bool safeMachine = machineName.Equals("node-01");
                    }
                }
            }
            """;

        var analyzer = new NonConstantTimeComparisonAnalyzer();
        var diagnostics = await RunAnalyzerAsync(analyzer, code);

        diagnostics.Should().HaveCount(17,
            because: "All 17 non-constant-time comparison vectors must be detected without flagging FixedTimeEquals, null checks, or non-secret English words");
        diagnostics.All(d => d.Id == DiagnosticIds.NonConstantTimeComparison).Should().BeTrue();
        diagnostics.All(d => d.Severity == DiagnosticSeverity.Warning).Should().BeTrue();
        diagnostics.All(d => d.GetMessage().Contains("ConstantTimeComparer.Shared.FixedTimeEquals()")).Should().BeTrue();
    }

    [Fact]
    public async Task HardcodedSecretAnalyzer_DetectsUtf8LiteralsCollectionExpressionsBase64HexAndKeyArguments()
    {
        var code = """
            namespace EricksonLopez.Security.Secrets
            {
                public sealed class SecretBuffer
                {
                    public static SecretBuffer FromUtf8(string value) => new();
                    public static SecretBuffer FromSpan(System.ReadOnlySpan<byte> bytes) => new();
                }

                public sealed class HmacSha256TokenHasher
                {
                    public HmacSha256TokenHasher(System.ReadOnlySpan<byte> key) { }
                }
            }

            namespace TestConsumer
            {
                using System;
                using System.Security.Cryptography;
                using System.Text;
                using EricksonLopez.Security.Secrets;
                using AliasedAesGcm = System.Security.Cryptography.AesGcm;

                public class HardcodedExamples
                {
                    private const string RawConstValue = "live_constant_value_1234";

                    // 1. Auto-property initializer (1 FLAW)
                    public string SecretKey { get; } = "hardcoded_property_secret";

                    public void Run()
                    {
                        // 2. UTF-8 string literal & .ToArray() (2 FLAWS)
                        ReadOnlySpan<byte> encryptionKey = "0123456789abcdef0123456789abcdef"u8;
                        byte[] signingKey = "0123456789abcdef0123456789abcdef"u8.ToArray();

                        // 3. C# 12 collection expression & byte[] initializer (2 FLAWS)
                        byte[] hmacKey = [0x01, 0x02, 0x03, 0x04, 0x05];
                        byte[] privateKey = new byte[] { 0x0A, 0x0B, 0x0C, 0x0D };

                        // 4. Convert.FromBase64String, Convert.FromHexString, Encoding.UTF8.GetBytes (3 FLAWS)
                        byte[] masterKey = Convert.FromBase64String("AQIDBAUGBwgJCgsMDQ4PEA==");
                        byte[] pepper = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
                        byte[] secretBytes = Encoding.UTF8.GetBytes("hardcoded_utf8_bytes_key");

                        // 5. const reference & constant interpolation (2 FLAWS)
                        string apiKey = RawConstValue;
                        string accessToken = $"bearer_{RawConstValue}";

                        // 6. Direct arguments to crypto / EricksonLopez.Security APIs, including aliased AesGcm & zero byte[32] (5 FLAWS)
                        using var aes1 = new AliasedAesGcm(new byte[32], 16);
                        using var hmac = new HMACSHA256([0x10, 0x20, 0x30, 0x40]);
                        _ = SecretBuffer.FromUtf8("hardcoded-secret-buffer");
                        _ = SecretBuffer.FromSpan("0123456789abcdef"u8);
                        _ = new HmacSha256TokenHasher(Convert.FromBase64String("AQIDBAUGBwgJCgsMDQ4PEA=="));

                        // 7. SAFE CSPRNG-filled key buffer (must NOT flag uninitialized local destination array)
                        byte[] dynamicEncryptionKey = new byte[32];
                        RandomNumberGenerator.Fill(dynamicEncryptionKey);
                        using var safeAes = new AliasedAesGcm(dynamicEncryptionKey, 16);
                    }
                }
            }
            """;

        var analyzer = new HardcodedSecretAnalyzer();
        var diagnostics = await RunAnalyzerAsync(analyzer, code);

        diagnostics.Should().HaveCount(15);
        diagnostics.All(d => d.Id == DiagnosticIds.HardcodedSecret).Should().BeTrue();
        diagnostics.All(d => d.Severity == DiagnosticSeverity.Warning).Should().BeTrue();
    }

    [Fact]
    public async Task InsecurePasswordAlgorithmAnalyzer_DetectsWeakCiphersAliasesEcbCbcLowPbkdf2AndWeakPrng()
    {
        var code = """
            namespace TestConsumer
            {
                using System;
                using System.Security.Cryptography;
                using AliasedDes = System.Security.Cryptography.DES;
                using AliasedRng = System.Random;

                public class CryptoConsumer
                {
                    public Guid GenerateAuthToken()
                    {
                        // 1. Guid.NewGuid returned from security-named method (1 FLAW)
                        return Guid.NewGuid();
                    }

                    public void Execute(byte[] password, byte[] salt, byte[] key, byte[] iv, byte[] documentData, Random injectedRng)
                    {
                        // SAFE: OWASP PBKDF2 thresholds, unkeyed hash on non-password data, and non-security Guid
                        var safePbkdf2Sha256 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
                        var safePbkdf2Sha512 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210_000, HashAlgorithmName.SHA512, 64);
                        var safeDocHash = SHA256.HashData(documentData);
                        Guid correlationId = Guid.NewGuid();

                        // 2. Weak hashes & MACs + string factory (5 FLAWS)
                        using var md5 = MD5.Create();
                        using var sha1 = SHA1.Create();
                        using var hmacSha1 = new HMACSHA1(key);
                        var weakHmacMd5 = HMACMD5.HashData(key, documentData);
                        using var factoryMd5 = HashAlgorithm.Create("MD5");

                        // 3. Fast unkeyed hash on password — static & instance ComputeHash (2 FLAWS)
                        var unkeyedSha256 = SHA256.HashData(password);
                        using var sha512 = SHA512.Create();
                        var instanceHash = sha512.ComputeHash(password);

                        // 4. PBKDF2 default SHA-1 constructor, explicit SHA-1, and under-iterated SHA-256/SHA-512 (4 FLAWS)
                        using var defaultSha1Ctor = new Rfc2898DeriveBytes(password, salt, 10_000);
                        var explicitSha1 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA1, 20);
                        var lowIterSha256 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
                        var lowIterSha512 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 50_000, HashAlgorithmName.SHA512, 64);

                        // 5. Broken symmetric ciphers (including using alias) & AES ECB/CBC modes (6 FLAWS)
                        using var des = AliasedDes.Create();
                        using var tdes = TripleDES.Create();
                        using var rc2 = RC2.Create();
                        using var aes = Aes.Create();
                        aes.Mode = CipherMode.ECB;
                        aes.Mode = CipherMode.CBC;
                        _ = aes.EncryptEcb(documentData, PaddingMode.PKCS7);

                        // 6. Non-cryptographic Random & Guid.NewGuid in secret context (4 FLAWS)
                        var localRng = new AliasedRng();
                        var sharedVal = Random.Shared.Next();
                        injectedRng.NextBytes(key);
                        string apiKey = Guid.NewGuid().ToString();
                    }
                }
            }
            """;

        var analyzer = new InsecurePasswordAlgorithmAnalyzer();
        var diagnostics = await RunAnalyzerAsync(analyzer, code);

        diagnostics.Should().HaveCount(22);
        diagnostics.All(d => d.Id == DiagnosticIds.InsecurePasswordAlgorithm).Should().BeTrue();
        diagnostics.All(d => d.Severity == DiagnosticSeverity.Error).Should().BeTrue();
    }

    [Fact]
    public async Task LoggingRawSecretAnalyzer_ReportsErrorSeverity_DetectsConsoleDebugActivitySemanticTypesAndUnmasking()
    {
        var code = """
            namespace EricksonLopez.Security.Abstractions.Primitives
            {
                public readonly struct Redacted<T>
                {
                    public Redacted(T value) => UnsafeValue = value;
                    public T UnsafeValue { get; }
                    public override string ToString() => "[REDACTED]";
                }

                public readonly struct Secret<T>
                {
                    public Secret(T value) => Value = value;
                    public T Value { get; }
                }
            }

            namespace EricksonLopez.Security.Memory
            {
                public sealed class SecretBuffer : System.IDisposable
                {
                    public void Dispose() { }
                }
            }

            namespace TestConsumer
            {
                using System;
                using System.Diagnostics;
                using EricksonLopez.Security.Abstractions.Primitives;
                using EricksonLopez.Security.Memory;

                public interface ILogger
                {
                    void LogInformation(string message, params object[] args);
                    void LogError(string message, params object[] args);
                }

                public sealed class IssuanceResult
                {
                    public string PlaintextApiKey { get; set; } = "";
                }

                public class LoginService
                {
                    public void Process(
                        ILogger? logger,
                        Activity activity,
                        SecretBuffer buf,
                        Redacted<string> redactedToken,
                        Secret<string> wrappedSecret,
                        IssuanceResult issuance,
                        string secretToken,
                        string apiKey,
                        string password,
                        string unRedactedPassword,
                        string username)
                    {
                        // 1. Direct & null-conditional ILogger arguments (2 FLAWS)
                        logger?.LogInformation("Token: {Token}", secretToken);
                        logger?.LogError("ApiKey failure: {Key}", apiKey);

                        // 2. Interpolated & string.Format leaks (3 FLAWS)
                        logger?.LogInformation($"Authenticating {username} with {password}");
                        logger?.LogError(string.Format("Multi leak: {0} / {1}", secretToken, apiKey));

                        // 3. Non-ILogger sinks: Console, Console.Error, Debug, Trace, Activity.SetTag (5 FLAWS)
                        Console.WriteLine(secretToken);
                        Console.Error.WriteLine(apiKey);
                        Debug.WriteLine(password);
                        Trace.WriteLine(secretToken);
                        activity.SetTag("auth.secret", secretToken);

                        // 4. Semantic secret type with non-sensitive variable name 'buf' (1 FLAW)
                        logger?.LogInformation("Buffer: {B}", buf);

                        // 5. Unmasking properties (.UnsafeValue, .PlaintextApiKey, Secret<T>.Value) & substring-bypass attempt (4 FLAWS)
                        logger?.LogInformation("Unmasked1: {V}", redactedToken.UnsafeValue);
                        logger?.LogInformation("Unmasked2: {V}", issuance.PlaintextApiKey);
                        logger?.LogInformation("Unmasked3: {V}", wrappedSecret.Value);
                        logger?.LogInformation("Substring bypass: {V}", unRedactedPassword);

                        // 6. SAFE: Semantic Redacted<T> wrapper & non-sensitive values
                        logger?.LogInformation("Safe redacted struct: {Token}", redactedToken);
                        logger?.LogInformation($"Safe interpolated redacted: {redactedToken}");
                        logger?.LogInformation("Processing user {User}", username);
                        activity.SetTag("user.name", username);
                    }
                }
            }
            """;

        var analyzer = new LoggingRawSecretAnalyzer();
        var diagnostics = await RunAnalyzerAsync(analyzer, code);

        diagnostics.Should().HaveCount(15);
        diagnostics.All(d => d.Id == DiagnosticIds.LoggingRawSecret).Should().BeTrue();
        diagnostics.All(d => d.Severity == DiagnosticSeverity.Error).Should().BeTrue();
    }
}
