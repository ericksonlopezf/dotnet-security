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

public sealed class Wave2CoverageCompletionTests
{
    private static CSharpCompilation CreateCompilation(
        string sourceCode,
        OutputKind outputKind = OutputKind.DynamicallyLinkedLibrary,
        bool allowUnsafe = false)
    {
        var syntaxTree = CSharpSyntaxTree.ParseText(sourceCode);

        var references = new List<MetadataReference>
        {
            MetadataReference.CreateFromFile(typeof(object).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(Console).Assembly.Location),
            MetadataReference.CreateFromFile(typeof(ImmutableArray).Assembly.Location),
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
            MetadataReference.CreateFromFile(typeof(HMACSHA256).Assembly.Location),
        };

        var runtimeAssembly = Assembly.Load("System.Runtime");
        if (runtimeAssembly is not null)
        {
            references.Add(MetadataReference.CreateFromFile(runtimeAssembly.Location));
        }

        return CSharpCompilation.Create(
            "Wave2AnalyzerCoverageAssembly",
            [syntaxTree],
            references,
            new CSharpCompilationOptions(outputKind, allowUnsafe: allowUnsafe));
    }

    private static async Task<ImmutableArray<Diagnostic>> RunAnalyzerAsync(
        DiagnosticAnalyzer analyzer,
        string sourceCode,
        OutputKind outputKind = OutputKind.DynamicallyLinkedLibrary,
        bool allowUnsafe = false)
    {
        var compilation = CreateCompilation(sourceCode, outputKind, allowUnsafe);
        var withAnalyzers = compilation.WithAnalyzers(ImmutableArray.Create(analyzer));
        return await withAnalyzers.GetAnalyzerDiagnosticsAsync();
    }

    private static T InvokeSemanticHelper<T>(string methodName, params object?[] args)
    {
        var helperType = typeof(HardcodedSecretAnalyzer).Assembly
            .GetType("EricksonLopez.Security.Analyzers.AnalyzerSemanticHelpers", throwOnError: true)!;
        var method = helperType.GetMethod(methodName, BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!;
        return (T)method.Invoke(null, args)!;
    }

    [Fact]
    public void AnalyzerSemanticHelpers_DirectNullAcronymAndSymbolBranches_BehaveDeterministically()
    {
        var code = """
            namespace EricksonLopez.Security
            {
                public sealed class Secret { public string Value => ""; }
                public sealed class OpaqueToken { public string Value => ""; }
                public sealed class ApiKey { }
                public sealed class ApiKeyIssuanceResult { }
                public sealed class PasswordHash { public string Value => ""; }
                public sealed class PublicBadge { public string Value => ""; }
                public sealed class SecretBuffer { } // Not IDisposable -> false branch of ImplementsIDisposable
                public sealed class ProtectedSecret : System.IAsyncDisposable
                {
                    public System.Threading.Tasks.ValueTask DisposeAsync() => default;
                }
            }
            """;

        var compilation = CreateCompilation(code);

        InvokeSemanticHelper<bool>("IsEricksonLopezSecurityNamespace", [null]).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsEricksonLopezSecurityNamespace", compilation.GlobalNamespace).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsDisposableSecretType", [null]).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsSemanticSecretType", [null]).Should().BeFalse();
        InvokeSemanticHelper<bool>("InheritsFromOrEquals", null, "Encoding", "System.Text").Should().BeFalse();

        InvokeSemanticHelper<bool>("IsPasswordName", [null]).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsPasswordName", string.Empty).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsPasswordName", "userPassphrase").Should().BeTrue();
        InvokeSemanticHelper<bool>("IsPasswordName", "username").Should().BeFalse();

        // Uppercase acronym and multi-upper word-boundary splitting (lines 208-216)
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", [null]).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "1234___").Should().BeFalse();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "PIN").Should().BeTrue();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "USER_PIN").Should().BeTrue();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "OTPValue").Should().BeTrue();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "JKTThumbprint").Should().BeTrue();
        InvokeSemanticHelper<bool>("IsSensitiveComparisonOrLogName", "HTTPStatus").Should().BeFalse();

        var iDisposable = compilation.GetSpecialType(SpecialType.System_IDisposable);
        var iAsyncDisposable = compilation.GetTypeByMetadataName("System.IAsyncDisposable")!;
        InvokeSemanticHelper<bool>("ImplementsIDisposable", iDisposable).Should().BeTrue();
        InvokeSemanticHelper<bool>("ImplementsIDisposable", iAsyncDisposable).Should().BeTrue();

        var nonDisposableSecretBuffer = compilation.GetTypeByMetadataName("EricksonLopez.Security.SecretBuffer")!;
        InvokeSemanticHelper<bool>("IsDisposableSecretType", nonDisposableSecretBuffer).Should().BeFalse();

        var asyncProtectedSecret = compilation.GetTypeByMetadataName("EricksonLopez.Security.ProtectedSecret")!;
        InvokeSemanticHelper<bool>("IsDisposableSecretType", asyncProtectedSecret).Should().BeTrue();
        InvokeSemanticHelper<bool>("IsSemanticSecretType", asyncProtectedSecret).Should().BeTrue();

        foreach (var secretTypeName in new[] { "Secret", "OpaqueToken", "ApiKey", "ApiKeyIssuanceResult", "PasswordHash" })
        {
            var sym = compilation.GetTypeByMetadataName($"EricksonLopez.Security.{secretTypeName}")!;
            InvokeSemanticHelper<bool>("IsSemanticSecretType", sym).Should().BeTrue();
        }

        var publicBadge = compilation.GetTypeByMetadataName("EricksonLopez.Security.PublicBadge")!;
        InvokeSemanticHelper<bool>("IsSemanticSecretType", publicBadge).Should().BeFalse();
    }

    [Fact]
    public async Task HardcodedSecretAnalyzer_CoversVarArgsFunctionPointersCollectionsAndToArrayBranches()
    {
        var code = """
            namespace TestSpace;
            using System;
            using System.Collections.Generic;
            using System.Linq;
            using System.Text;

            public sealed class HardcodedEdgeCases
            {
                private string _secretKey = "";

                public static void AcceptVarArgs(__arglist) { }
                public static byte[] ToArray() => Array.Empty<byte>();
                public static byte GetDynamicByte() => 0x42;

                public unsafe void Exercise(delegate*<string, void> fnPtr)
                {
                    // __arglist argument has Parameter == null
                    AcceptVarArgs(__arglist("hardcoded_vararg_secret"));

                    // Function pointer parameter has ContainingType == null
                    if (fnPtr != null)
                    {
                        fnPtr("not_sensitive_param_name");
                    }

                    // Field assignment (IFieldReferenceOperation -> line 243)
                    _secretKey = "hardcoded_field_secret";

                    // Array creation edge cases
                    int[] apiKeyInts = new int[] { 1, 2, 3, 4 };
                    byte[] apiKeyShort = new byte[] { 1, 2 };
                    byte dyn = GetDynamicByte();
                    byte[] apiKeyDynamic = new byte[] { dyn, 2, 3, 4 };

                    // Collection expression edge cases
                    byte[] secretShortColl = [1, 2];
                    int[] secretIntColl = [1, 2, 3, 4];
                    byte[] spreadPart = GetDynamicBytes();
                    byte[] secretSpreadColl = [..spreadPart, 1, 2, 3, 4];
                    byte[] secretDynColl = [dyn, 2, 3, 4];
                    ReadOnlySpan<byte> secretByteSpan = [10, 20, 30, 40];
                    ReadOnlySpan<int> secretIntSpan = [10, 20, 30, 40];

                    // Static Enumerable.ToArray vs 0-arg custom ToArray
                    byte[] linqSecretKey = Enumerable.ToArray(Encoding.UTF8.GetBytes("linq_secret_bytes"));
                    byte[] zeroArgToArraySecret = ToArray();
                }

                private static byte[] GetDynamicBytes() => new byte[2];
            }
            """;

        var diagnostics = await RunAnalyzerAsync(new HardcodedSecretAnalyzer(), code, allowUnsafe: true);

        // Expect: _secretKey assignment, secretByteSpan collection, linqSecretKey Enumerable.ToArray
        diagnostics.Select(d => d.Id).Should().AllBe(DiagnosticIds.HardcodedSecret);
        diagnostics.Should().HaveCount(3);
    }

    [Fact]
    public async Task InsecurePasswordAlgorithmAnalyzer_CoversNumericCipherModesHashAlgorithmConstructorsAndGuidContexts()
    {
        var code = """
            namespace TestSpace;
            using System;
            using System.Security.Cryptography;

            public sealed class CustomNonCryptoHasher
            {
                public byte[] ComputeHash(byte[] password) => password;
            }

            public sealed class NonCryptoModeHolder
            {
                public int Mode { get; set; }
            }

            public sealed class InsecureEdgeCases
            {
                private string _apiToken = Guid.NewGuid().ToString();
                private string _correlationId = Guid.NewGuid().ToString();

                public string AccessToken { get; } = Guid.NewGuid().ToString();
                public string TraceId { get; } = Guid.NewGuid().ToString();

                public static void TakeSecret(string secretToken) { }
                public static void TakeNormal(string itemId) { }

                public void Exercise(CipherMode dynamicMode, string dynamicAlgName, byte[] passwordBytes, byte[] hmacKey)
                {
                    using var aes = Aes.Create();
                    aes.KeySize = 256;
                    aes.Mode = (CipherMode)1;
                    aes.Mode = (CipherMode)2;
                    aes.Mode = (CipherMode)3;
                    aes.Mode = (CipherMode)4;
                    aes.Mode = (CipherMode)5;
                    aes.Mode = (CipherMode)99;
                    aes.Mode = dynamicMode;

                    var nonCrypto = new NonCryptoModeHolder();
                    nonCrypto.Mode = 1;

                    // HashAlgorithmName constructor forms and variable form
                    byte[] salt = new byte[16];
                    _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 600_000, new HashAlgorithmName("SHA1"), 32);
                    _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 1000, new HashAlgorithmName("SHA512"), 32);
                    _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 700_000, new HashAlgorithmName(), 32);
                    _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 700_000, new HashAlgorithmName(dynamicAlgName), 32);
                    var localAlg = HashAlgorithmName.SHA256;
                    _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 700_000, localAlg, 32);

                    // Non-crypto ComputeHash and keyed HMACSHA256.HashData on password operand (must NOT flag)
                    _ = new CustomNonCryptoHasher().ComputeHash(passwordBytes);
                    _ = HMACSHA256.HashData(hmacKey, passwordBytes);
                    _ = SHA256.HashData(new byte[8]);

                    // Guid.NewGuid contexts
                    string assignedToken;
                    assignedToken = Guid.NewGuid().ToString();
                    string assignedNormal;
                    assignedNormal = Guid.NewGuid().ToString();

                    TakeSecret(Guid.NewGuid().ToString());
                    TakeNormal(Guid.NewGuid().ToString());
                    _ = Guid.NewGuid();
                }
            }
            """;

        var diagnostics = await RunAnalyzerAsync(new InsecurePasswordAlgorithmAnalyzer(), code);
        diagnostics.Select(d => d.Id).Should().AllBe(DiagnosticIds.InsecurePasswordAlgorithm);

        // _apiToken (1) + AccessToken (1) + CipherModes 1..5 (5) + SHA1 ctor (1) + 1000 iter SHA512 (1) + assignedToken (1) + TakeSecret (1) = 11
        diagnostics.Should().HaveCount(11);

        var topLevelCode = """
            return System.Guid.NewGuid() == System.Guid.Empty ? 0 : 1;
            """;
        var topLevelDiagnostics = await RunAnalyzerAsync(
            new InsecurePasswordAlgorithmAnalyzer(),
            topLevelCode,
            OutputKind.ConsoleApplication);
        topLevelDiagnostics.Should().BeEmpty();
    }

    [Fact]
    public async Task LoggingRawSecretAnalyzer_CoversConcreteLoggersCollectionExpressionsInnerCallsAndValueProperties()
    {
        var code = """
            namespace Microsoft.Extensions.Logging
            {
                public interface ILogger
                {
                    void Log(object? state);
                }
            }

            namespace EricksonLopez.Security
            {
                public sealed class Secret { public string Value => "s"; }
                public sealed class OpaqueToken { public string Value => "t"; }
                public sealed class PasswordHash { public string Value => "h"; }
                public sealed class PublicMeta { public string Value => "m"; }
            }

            namespace TestSpace
            {
                using System;
                using EricksonLopez.Security;
                using Microsoft.Extensions.Logging;

                public static class Redacted
                {
                    public static string From(string value) => "[REDACTED]";
                    public static string Create(string value) => "[REDACTED]";
                    public static string UnredactedPassthrough(string value) => value;
                }

                public sealed class ConcreteLogger : ILogger
                {
                    public void Log(object? state) { }
                    public void LogInformation(string template, object?[] args) { }
                }

                public sealed class NonLoggerWithLogMethod : IDisposable
                {
                    public static void LogInformation(string value) { }
                    public void Dispose() { }
                }

                public sealed class ExternalWrapper
                {
                    public string Value => "safe";
                }

                public sealed class LoggingEdgeCases
                {
                    private static string GetAccessToken() => "tok";
                    private static Secret LoadRecord() => new();
                    private static string WrapDisplay(string text) => text;
                    private static string GetBanner() => "hello";

                    public void Exercise(
                        ConcreteLogger logger,
                        string apiKey,
                        string[] extraSecrets,
                        string normalMessage,
                        Secret sec,
                        OpaqueToken opaque,
                        PasswordHash pwdHash,
                        PublicMeta pubMeta,
                        ExternalWrapper ext)
                    {
                        NonLoggerWithLogMethod.LogInformation(apiKey);

                        // Concrete class implementing ILogger + collection expression with spread
                        logger.Log(apiKey);
                        logger.LogInformation("{A}", [apiKey, ..extraSecrets]);

                        // Inner invocations
                        Console.WriteLine(GetAccessToken());
                        Console.WriteLine(LoadRecord());
                        Console.WriteLine(WrapDisplay(apiKey));
                        Console.WriteLine(GetBanner());
                        Console.WriteLine(normalMessage.Trim());

                        // Redacted static methods returning string
                        Console.WriteLine(Redacted.From(apiKey));
                        Console.WriteLine(Redacted.Create(apiKey));
                        Console.WriteLine(Redacted.UnredactedPassthrough(apiKey));

                        // Unmasking Value properties vs benign Value properties
                        Console.WriteLine(sec.Value);
                        Console.WriteLine(opaque.Value);
                        Console.WriteLine(pwdHash.Value);
                        Console.WriteLine(pubMeta.Value);
                        Console.WriteLine(ext.Value);
                    }
                }
            }
            """;

        var diagnostics = await RunAnalyzerAsync(new LoggingRawSecretAnalyzer(), code);
        diagnostics.Select(d => d.Id).Should().AllBe(DiagnosticIds.LoggingRawSecret);

        // logger.Log(apiKey) (1) + [apiKey, ..extraSecrets] (2) + GetAccessToken (1) + LoadRecord (1) + WrapDisplay(apiKey) (1)
        // + UnredactedPassthrough(apiKey) (1) + sec.Value (1) + opaque.Value (1) + pwdHash.Value (1) = 10
        diagnostics.Should().HaveCount(10);
    }

    [Fact]
    public async Task NonConstantTimeComparisonAnalyzer_CoversPatternClausesSwitchesSpansAndByteEnumerables()
    {
        var code = """
            namespace TestSpace;
            using System;
            using System.Collections.Generic;
            using System.Linq;

            public sealed class ComparisonEdgeCases
            {
                public void Exercise(
                    string? apiToken,
                    string normalLabel,
                    int statusCode,
                    ReadOnlyMemory<byte> tokenMemory,
                    ReadOnlySpan<char> passwordChars,
                    List<byte> secretKeyList)
                {
                    // Non-secret-comparable 1-arg Equals, null comparisons, object.Equals(int, int)
                    _ = statusCode.Equals(200);
                    _ = string.Equals(apiToken, null);
                    _ = string.Equals(null, apiToken);
                    _ = object.Equals(1, 2);

                    // IsPattern edge cases
                    if (statusCode is 200) { }
                    if (normalLabel is "ok") { }
                    if (apiToken is "tokA" or "tokB") { }
                    if (apiToken is null or "tokC") { }
                    if (apiToken is { Length: > 1 } and { Length: < 64 }) { }

                    // Switch statement edge cases
                    switch (statusCode)
                    {
                        case 200:
                            break;
                    }

                    switch (normalLabel)
                    {
                        case "public":
                            break;
                    }

                    switch (apiToken)
                    {
                        case null:
                            break;
                        default:
                            break;
                    }

                    switch (apiToken)
                    {
                        case { Length: 0 }:
                            break;
                        case "sec1" or "sec2":
                            break;
                    }

                    // Switch expression edge cases
                    _ = statusCode switch { 200 => 1, _ => 0 };
                    _ = normalLabel switch { "ok" => 1, _ => 0 };
                    _ = apiToken switch { null => 0, _ => 1 };

                    // ReadOnlyMemory<byte>, ReadOnlySpan<char>, and List<byte> implementing IEnumerable<byte>
                    _ = tokenMemory.Equals(tokenMemory);
                    _ = passwordChars.SequenceEqual(passwordChars);
                    _ = Enumerable.SequenceEqual(secretKeyList, secretKeyList);
                }
            }
            """;

        var diagnostics = await RunAnalyzerAsync(new NonConstantTimeComparisonAnalyzer(), code);
        diagnostics.Select(d => d.Id).Should().AllBe(DiagnosticIds.NonConstantTimeComparison);

        // is "tokA" or "tokB" (1) + is null or "tokC" (1) + switch pattern "sec1" or "sec2" (1)
        // + tokenMemory.Equals (1) + passwordChars.SequenceEqual (1) + secretKeyList SequenceEqual (1) = 6
        diagnostics.Should().HaveCount(6);
    }

    [Fact]
    public async Task UndisposedSecretBufferAnalyzer_CoversCustomInterfaceImplPropertyEmptyAwaitCastAndUsingBlock()
    {
        var code = """
            namespace EricksonLopez.Security.Abstractions.Primitives
            {
                public interface ISecretBuffer : System.IDisposable
                {
                }
            }

            namespace EricksonLopez.Security.Memory
            {
                using System.Threading.Tasks;
                using EricksonLopez.Security.Abstractions.Primitives;

                public sealed class SecretBuffer : ISecretBuffer
                {
                    public static SecretBuffer Empty => new();
                    public void Dispose() { }
                    public static SecretBuffer Create() => new();
                    public static Task<SecretBuffer> CreateAsync() => Task.FromResult(new SecretBuffer());
                }
            }

            namespace ExternalConsumers
            {
                using System.Threading.Tasks;
                using EricksonLopez.Security.Abstractions.Primitives;
                using EricksonLopez.Security.Memory;

                public sealed class CustomBufferImpl : ISecretBuffer
                {
                    public void Dispose() { }
                }

                public sealed class Consumer
                {
                    public async Task RunAsync()
                    {
                        var emptyProp = SecretBuffer.Empty;

                        using (var blockScoped = SecretBuffer.Create())
                        {
                        }

                        var leakedCustom = new CustomBufferImpl();
                        ISecretBuffer leakedAsyncCast = (ISecretBuffer)await SecretBuffer.CreateAsync();
                    }
                }
            }
            """;

        var diagnostics = await RunAnalyzerAsync(new UndisposedSecretBufferAnalyzer(), code);
        diagnostics.Select(d => d.Id).Should().AllBe(DiagnosticIds.UndisposedSecretBuffer);
        diagnostics.Should().HaveCount(2);
    }

    [Fact]
    public async Task AnalyzerBranchSaturation_CoversRemainingCompoundConditionsAcrossAllFiveAnalyzers()
    {
        // 1. HardcodedSecretAnalyzer compound branches
        var hardcodedCode = """
            namespace EricksonLopez.Security
            {
                public static class SecretBuffer
                {
                    public static void FromSpan(System.ReadOnlySpan<byte> data) { }
                    public static void FromUtf8(string text) { }
                    public static void NonFactory(string text) { }
                }

                public static class KeyConsumer
                {
                    public static void Consume(byte[] key, int tagSize) { }
                }
            }

            namespace CustomSpace
            {
                using System;
                using EricksonLopez.Security;

                public static class Convert
                {
                    public static byte[] FromBase64String(string secret) => Array.Empty<byte>();
                    public static byte[] FromHexString(string secret) => Array.Empty<byte>();
                }

                public static class ExternalConsumer
                {
                    public static void Consume(byte[] key) { }
                }

                public sealed class PropsBox
                {
                    public string BenignLabel { get; } = "benign_constant_text";
                }

                public sealed class Runner
                {
                    public void Run(int dynamicLen)
                    {
                        string uninitA, initSecret = "12345";
                        _ = uninitA = "ok";

                        SecretBuffer.FromSpan([1, 2, 3, 4]);
                        SecretBuffer.FromUtf8("utf8_secret");
                        SecretBuffer.NonFactory("benign_arg");

                        KeyConsumer.Consume(new byte[16], 16);
                        KeyConsumer.Consume(new byte[2], 16);
                        KeyConsumer.Consume(new byte[dynamicLen], 16);
                        ExternalConsumer.Consume(new byte[16]);

                        byte[] c1 = Convert.FromBase64String("custom_convert");
                        byte[] c2 = Convert.FromHexString("01020304");
                        byte[] s1 = System.Convert.FromHexString("0102030405");

                        ReadOnlySpan<byte> wsSecret = "    "u8;
                        ReadOnlySpan<byte> shortSecret = "ab"u8;
                        ReadOnlySpan<byte> validUtf8Secret = "valid_utf8_secret"u8;
                    }
                }
            }
            """;
        var hardcodedDiags = await RunAnalyzerAsync(new HardcodedSecretAnalyzer(), hardcodedCode);
        hardcodedDiags.Should().NotBeEmpty();

        // 2. InsecurePasswordAlgorithmAnalyzer compound branches
        var insecureCode = """
            namespace CustomCrypto
            {
                public sealed class MD5
                {
                    public static void Create() { }
                }

                public sealed class RIPEMD160
                {
                    public static void Create() { }
                }

                public sealed class Rfc2898DeriveBytes
                {
                    public Rfc2898DeriveBytes() { }
                    public static void Pbkdf2(string p) { }
                }

                public sealed class Guid
                {
                    public static void NewGuid() { }
                }

                public sealed class NonSymmetricCipher
                {
                    public void EncryptEcb() { }
                }

                public sealed class FakeRandomHolder
                {
                    public static System.Random Shared => new();
                }

                public sealed class HashAlgBox
                {
                    public System.Security.Cryptography.HashAlgorithmName Alg => System.Security.Cryptography.HashAlgorithmName.SHA256;
                }

                public abstract class CustomDerivedHash : System.Security.Cryptography.HashAlgorithm
                {
                }
            }

            namespace RunSpace
            {
                using System;
                using System.Security.Cryptography;

                public sealed class Runner
                {
                    public string SecretTokenProp { get { return Guid.NewGuid().ToString(); } }
                    public string BenignIdProp { get { return Guid.NewGuid().ToString(); } }

                    public void Run(
                        string dynName,
                        int dynIter,
                        byte[] passwordBytes,
                        Random injectedRandom,
                        CustomCrypto.HashAlgBox algBox,
                        CustomCrypto.CustomDerivedHash customHash)
                    {
                        _ = HashAlgorithm.Create();
                        _ = HashAlgorithm.Create(dynName);
                        _ = HashAlgorithm.Create("SHA256");

                        using var aes = Aes.Create();
                        Span<byte> buf = stackalloc byte[16];
                        _ = aes.EncryptEcb(buf, PaddingMode.PKCS7);
                        _ = aes.DecryptEcb(buf, PaddingMode.PKCS7);
                        _ = aes.EncryptCbc(buf, buf);
                        _ = aes.DecryptCbc(buf, buf);
                        new CustomCrypto.NonSymmetricCipher().EncryptEcb();

                        _ = SHA256.TryHashData(passwordBytes, buf, out _);
                        using var sha256 = SHA256.Create();
                        _ = sha256.ComputeHash(passwordBytes);
                        _ = sha256.TryComputeHash(passwordBytes, buf, out _);
                        _ = SHA384.HashData(passwordBytes);
                        _ = SHA512.HashData(passwordBytes);
                        _ = SHA3_256.HashData(passwordBytes);
                        _ = SHA3_384.HashData(passwordBytes);
                        _ = SHA3_512.HashData(passwordBytes);
                        _ = customHash.ComputeHash(passwordBytes);

                        byte[] salt = new byte[16];
                        _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, dynIter, HashAlgorithmName.SHA256, 32);
                        _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 250_000, HashAlgorithmName.SHA384, 32);
                        _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 600_000, new HashAlgorithmName("MD5"), 32);
                        _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 600_000, new HashAlgorithmName("SHA-1"), 32);
                        _ = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, 700_000, algBox.Alg, 32);

                        _ = new CustomCrypto.Rfc2898DeriveBytes();
                        CustomCrypto.Rfc2898DeriveBytes.Pbkdf2("p");
                        CustomCrypto.MD5.Create();
                        CustomCrypto.RIPEMD160.Create();
                        CustomCrypto.Guid.NewGuid();
                        _ = CustomCrypto.FakeRandomHolder.Shared.Next();
                        _ = injectedRandom.Next();
                    }
                }
            }
            """;
        var insecureDiags = await RunAnalyzerAsync(new InsecurePasswordAlgorithmAnalyzer(), insecureCode);
        insecureDiags.Should().NotBeEmpty();

        // 3. LoggingRawSecretAnalyzer compound branches
        var loggingCode = """
            namespace Microsoft.Extensions.Logging
            {
                public interface ILogger { }
                public static class LoggerExtensions
                {
                    public static void LogInformation(this ILogger logger, string? message) { }
                }
            }

            namespace EricksonLopez.Security
            {
                public sealed class ApiKey { }
                public sealed class Redacted
                {
                    public string UnsafeValue => "raw";
                }
            }

            namespace LogSpace
            {
                using System;
                using System.Diagnostics;
                using System.IO;
                using EricksonLopez.Security;
                using Microsoft.Extensions.Logging;

                public sealed class OtherWriterHolder
                {
                    public static TextWriter Out => TextWriter.Null;
                }

                public sealed class Runner
                {
                    public void Run(ILogger logger, Activity activity, TextWriter writer, Redacted redacted, string secretToken)
                    {
                        logger.LogInformation(secretToken);
                        activity.SetTag("k", secretToken);
                        activity.AddTag("k", secretToken);
                        activity.SetCustomProperty("k", secretToken);

                        Console.Out.WriteLine(secretToken);
                        Console.Error.WriteLine(secretToken);
                        writer.WriteLine(secretToken);
                        OtherWriterHolder.Out.WriteLine(secretToken);

                        Console.WriteLine(string.Format("{0}", secretToken));
                        Console.WriteLine(string.Concat(secretToken, "!"));
                        Console.WriteLine(string.Join(",", secretToken));

                        Console.WriteLine(new ApiKey());
                        Console.WriteLine(redacted);
                        Console.WriteLine(redacted.UnsafeValue);
                    }
                }
            }
            """;
        var loggingDiags = await RunAnalyzerAsync(new LoggingRawSecretAnalyzer(), loggingCode);
        loggingDiags.Should().NotBeEmpty();

        // 4. NonConstantTimeComparisonAnalyzer compound branches
        var comparisonCode = """
            namespace EricksonLopez.Security
            {
                public sealed class Secret
                {
                    public static bool operator ==(Secret a, Secret b) => true;
                    public static bool operator !=(Secret a, Secret b) => false;
                    public override bool Equals(object? obj) => false;
                    public override int GetHashCode() => 0;
                }
            }

            namespace CompSpace
            {
                using System;
                using System.Collections.Generic;
                using System.Collections.Immutable;
                using EricksonLopez.Security;

                public sealed class Runner
                {
                    private const string ExpectedConst = "const_tok";

                    public void Run(
                        string apiToken,
                        Span<byte> secretSpan,
                        Memory<byte> secretMem,
                        ImmutableArray<byte> secretImm,
                        IEnumerable<byte> secretEnum,
                        Span<int> intSpan,
                        Dictionary<byte, byte> dict)
                    {
                        _ = (new Secret()) == (new Secret());
                        _ = (apiToken + "") == (apiToken + "x");
                        _ = string.Compare(apiToken, "a");
                        _ = string.CompareOrdinal(apiToken, "a");
                        _ = apiToken.CompareTo("a");
                        _ = (new byte[] { 1, 2 }).SequenceEqual(new byte[] { 1, 2 });
                        _ = (apiToken + "").Equals(apiToken + "y");

                        if ((apiToken + "") is ExpectedConst) { }
                        if (apiToken is not "negated") { }

                        switch (apiToken + "")
                        {
                            case "s1":
                                break;
                        }

                        switch (apiToken + "")
                        {
                            case "p1" or "p2":
                                break;
                        }

                        _ = (apiToken + "") switch
                        {
                            "e1" => 1,
                            _ => 0,
                        };

                        _ = secretSpan == secretSpan;
                        _ = secretMem.Equals(secretMem);
                        _ = secretImm.Equals(secretImm);
                        _ = System.Linq.Enumerable.SequenceEqual(secretEnum, secretEnum);
                        _ = intSpan == intSpan;
                        _ = dict.Equals(dict);
                    }
                }
            }
            """;
        var compDiags = await RunAnalyzerAsync(new NonConstantTimeComparisonAnalyzer(), comparisonCode);
        compDiags.Should().NotBeEmpty();

        // 5. UndisposedSecretBufferAnalyzer compound branches
        var undisposedCode = """
            namespace EricksonLopez.Security.Memory
            {
                public sealed class SecretBuffer : System.IDisposable
                {
                    public static SecretBuffer Empty => new();
                    public void Dispose() { }
                    public static SecretBuffer Create() => new();
                }
            }

            namespace BufSpace
            {
                using System;
                using EricksonLopez.Security.Memory;

                public sealed class NonDisposableOwner
                {
                    public SecretBuffer? AutoProp { get; set; }
                    public SecretBuffer ComputedProp => SecretBuffer.Create();
                }

                public sealed class DisposableOwner : IDisposable
                {
                    public SecretBuffer? AutoProp { get; set; }
                    public void Dispose() => AutoProp?.Dispose();
                }

                public sealed class Runner
                {
                    public void Run()
                    {
                        SecretBuffer uninitialized;
                        SecretBuffer? nullBuf = null;
                        SecretBuffer? defaultBuf = default;
                        _ = nullBuf;
                        _ = defaultBuf;
                        _ = SecretBuffer.Empty;
                        _ = SecretBuffer.Create();
                        SecretBuffer.Create();

                        using var declScoped = SecretBuffer.Create();
                        uninitialized = SecretBuffer.Empty;
                        _ = uninitialized;
                    }
                }
            }
            """;
        var undisposedDiags = await RunAnalyzerAsync(new UndisposedSecretBufferAnalyzer(), undisposedCode);
        undisposedDiags.Should().NotBeEmpty();
    }

    [Fact]
    public async Task AnalyzerDeepBranchCompletion_CoversNullTypesOutVarsStructDefaultsAndNamedActivityTags()
    {
        // Direct helper & private type-guard checks
        var helperCode = """
            namespace CustomDisp
            {
                public interface IDisposable { }
                public interface IAsyncDisposable { }
                public sealed class FakeDisp : IDisposable, IAsyncDisposable { }
            }

            namespace EricksonLopez.Security
            {
                public interface ISecret : System.IDisposable { }
                public sealed class CryptographicKey : System.IDisposable
                {
                    public void Dispose() { }
                }
            }
            """;
        var comp = CreateCompilation(helperCode);
        InvokeSemanticHelper<bool>("ImplementsIDisposable", comp.GetTypeByMetadataName("CustomDisp.IDisposable")!).Should().BeFalse();
        InvokeSemanticHelper<bool>("ImplementsIDisposable", comp.GetTypeByMetadataName("CustomDisp.IAsyncDisposable")!).Should().BeFalse();
        InvokeSemanticHelper<bool>("ImplementsIDisposable", comp.GetTypeByMetadataName("CustomDisp.FakeDisp")!).Should().BeFalse();
        InvokeSemanticHelper<bool>("IsDisposableSecretType", comp.GetTypeByMetadataName("EricksonLopez.Security.ISecret")!).Should().BeTrue();
        InvokeSemanticHelper<bool>("IsDisposableSecretType", comp.GetTypeByMetadataName("EricksonLopez.Security.CryptographicKey")!).Should().BeTrue();

        var genericNullNsComp = CreateCompilation("""
            public sealed class GenericSymbols<IDisposable, Encoding>
            {
            }
            """);
        var genericType = genericNullNsComp.GetTypeByMetadataName("GenericSymbols`2")!;
        InvokeSemanticHelper<bool>("ImplementsIDisposable", genericType.TypeParameters[0]).Should().BeFalse();
        InvokeSemanticHelper<bool>("InheritsFromOrEquals", genericType.TypeParameters[1], "Encoding", "System.Text").Should().BeFalse();

        // Unresolved IDE IErrorTypeSymbol (container: null -> ContainingNamespace == null) resilience checks
        var errConvert = comp.CreateErrorTypeSymbol(null, "Convert", 0);
        var errKeyConsumer = comp.CreateErrorTypeSymbol(null, "Aes", 0);
        var errSha256 = comp.CreateErrorTypeSymbol(null, "SHA256", 0);
        var errMd5 = comp.CreateErrorTypeSymbol(null, "MD5", 0);

        var isEncMethod = typeof(HardcodedSecretAnalyzer).GetMethod("IsEncodingOrConvertHelper", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isEncMethod.Invoke(null, [errConvert])!).Should().BeFalse();

        var isKeyConsumerMethod = typeof(HardcodedSecretAnalyzer).GetMethod("IsCryptographicKeyConsumer", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isKeyConsumerMethod.Invoke(null, [null, "key"])!).Should().BeFalse();
        ((bool)isKeyConsumerMethod.Invoke(null, [errKeyConsumer, "key"])!).Should().BeFalse();

        var isFastHashMethod = typeof(InsecurePasswordAlgorithmAnalyzer).GetMethod("IsFastUnkeyedHashType", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isFastHashMethod.Invoke(null, [errSha256])!).Should().BeFalse();

        var tryWeakMethod = typeof(InsecurePasswordAlgorithmAnalyzer).GetMethod("TryGetWeakCryptoTypeName", BindingFlags.Static | BindingFlags.NonPublic)!;
        object?[] weakArgs = [errMd5, null];
        ((bool)tryWeakMethod.Invoke(null, weakArgs)!).Should().BeFalse();

        var analyzePbkdf2Method = typeof(InsecurePasswordAlgorithmAnalyzer).GetMethod("AnalyzePbkdf2Arguments", BindingFlags.Static | BindingFlags.NonPublic)!;
        analyzePbkdf2Method.Invoke(null, [default(OperationAnalysisContext), ImmutableArray<Microsoft.CodeAnalysis.Operations.IArgumentOperation>.Empty, Location.None, false]);

        // Generic type parameters with C# 11 static abstract members have ContainingNamespace == null; verify analyzers never throw NRE
        var staticAbstractGenerics = """
            namespace GenericNullNamespaceRegression;

            public interface IStaticOps
            {
                static abstract byte[] FromBase64String(string s);
                static abstract void Pbkdf2();
                static abstract void NewGuid();
                static abstract void RunWeak();
                static abstract void WriteLine(string s);
            }

            public static class GenericCaller
            {
                public static void Call<Convert, Rfc2898DeriveBytes, Guid, MD5, Console>(string secretToken)
                    where Convert : IStaticOps
                    where Rfc2898DeriveBytes : IStaticOps, new()
                    where Guid : IStaticOps
                    where MD5 : IStaticOps
                    where Console : IStaticOps
                {
                    byte[] apiKey = Convert.FromBase64String("hardcoded_1234");
                    _ = apiKey;
                    _ = new Rfc2898DeriveBytes();
                    Rfc2898DeriveBytes.Pbkdf2();
                    Guid.NewGuid();
                    MD5.RunWeak();
                    Console.WriteLine(secretToken);
                }
            }
            """;
        _ = await RunAnalyzerAsync(new HardcodedSecretAnalyzer(), staticAbstractGenerics);
        _ = await RunAnalyzerAsync(new InsecurePasswordAlgorithmAnalyzer(), staticAbstractGenerics);
        _ = await RunAnalyzerAsync(new LoggingRawSecretAnalyzer(), staticAbstractGenerics);

        var isDirectEq = typeof(NonConstantTimeComparisonAnalyzer)
            .GetMethod("IsDirectEqualityTargetType", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isDirectEq.Invoke(null, [null])!).Should().BeFalse();

        var isInvComp = typeof(NonConstantTimeComparisonAnalyzer)
            .GetMethod("IsInvocationComparableSecretType", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isInvComp.Invoke(null, [null])!).Should().BeFalse();

        // HardcodedSecretAnalyzer: multi-dim byte[,], 0-arg Convert.FromBase64String
        var hardcoded2 = """
            namespace System
            {
                public static class Convert
                {
                    public static byte[] FromBase64String() => Array.Empty<byte>();
                }
            }

            namespace EricksonLopez.Security
            {
                public static class MultiDimKeyConsumer
                {
                    public static void UseKey(object key) { }
                }
            }

            namespace HSpace
            {
                public sealed class Runner
                {
                    public void Run()
                    {
                        EricksonLopez.Security.MultiDimKeyConsumer.UseKey(new byte[4, 4]);
                        EricksonLopez.Security.MultiDimKeyConsumer.UseKey(new byte[8L]);
                        byte[] zeroAllocLocalSecret = new byte[16];
                        _ = zeroAllocLocalSecret;
                        byte[] k = System.Convert.FromBase64String();
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new HardcodedSecretAnalyzer(), hardcoded2);

        // InsecurePasswordAlgorithmAnalyzer: non-Guid.NewGuid, non-int Mode constant, non-constant ctor iterations, __arglist(Guid.NewGuid()), lambda returns
        var insecure2 = """
            namespace System.Security.Cryptography
            {
                public static class FakeCustomFactory
                {
                    public static void Create(int code) { }
                }
            }

            namespace ISpace
            {
                using System;
                using System.Security.Cryptography;

                public static class NotAGuid
                {
                    public static int NewGuid() => 0;
                }

                public sealed class OtherHashAlgConvertible
                {
                    public OtherHashAlgConvertible(string s) { }
                    public static implicit operator HashAlgorithmName(OtherHashAlgConvertible c) => HashAlgorithmName.SHA256;
                }

                public sealed class RngBox
                {
                    public Random InstanceProp => new();
                }

                public abstract class CustomStringModeSymmetric : SymmetricAlgorithm
                {
                    public new string Mode
                    {
                        get => "GCM";
                        set { }
                    }
                }

                public sealed class Runner
                {
                    private readonly Func<Guid> _fieldLambda = () =>
                    {
                        return Guid.NewGuid();
                    };

                    public static void VarArgs(__arglist) { }

                    public Guid CreateSecretTokenViaLambda()
                    {
                        Func<Guid> f = () =>
                        {
                            return Guid.NewGuid();
                        };
                        return f();
                    }

                    public Guid CreateBenignIdViaLambda()
                    {
                        Func<Guid> f = () =>
                        {
                            return Guid.NewGuid();
                        };
                        return f();
                    }

                    public void Run(CustomStringModeSymmetric customSym, RngBox rngBox, byte[] pwd, byte[] salt, int dynIter)
                    {
                        _ = _fieldLambda();
                        FakeCustomFactory.Create(123);
                        _ = rngBox.InstanceProp.Next();
                        _ = NotAGuid.NewGuid();
                        customSym.Mode = "CBC";
                        using var kdf = new Rfc2898DeriveBytes(pwd, salt, dynIter, HashAlgorithmName.SHA256);
                        _ = Rfc2898DeriveBytes.Pbkdf2(pwd, salt, 700_000, new HashAlgorithmName(null!), 32);
                        _ = Rfc2898DeriveBytes.Pbkdf2(pwd, salt, 700_000, new OtherHashAlgConvertible("SHA256"), 32);
                        VarArgs(__arglist(Guid.NewGuid()));
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new InsecurePasswordAlgorithmAnalyzer(), insecure2);

        var customPbkdf2Code = """
            namespace System.Security.Cryptography
            {
                public static class Rfc2898DeriveBytes
                {
                    public static void Pbkdf2(string iterations) { }
                    public static void Pbkdf2(__arglist) { }
                }
            }

            namespace CallSpace
            {
                public static class Caller
                {
                    public static void Call()
                    {
                        System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2("not_an_int");
                        System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(__arglist(1));
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new InsecurePasswordAlgorithmAnalyzer(), customPbkdf2Code);

        // LoggingRawSecretAnalyzer: reverse named Activity args, __arglist Console.WriteLine & Activity.SetTag, static interface ILogger, Console non-Out/Error, method group cast, array without init
        var logging2 = """
            namespace Microsoft.Extensions.Logging
            {
                public interface ILogger
                {
                    static void LogInformation(string msg) { }
                }
            }

            namespace LSpace
            {
                using System;
                using System.Diagnostics;
                using System.IO;

                public static class Console
                {
                    public static TextWriter CustomStream => TextWriter.Null;
                }

                public sealed class Runner
                {
                    private static void DummyCallback() { }

                    public void Run(Activity activity, string secretToken)
                    {
                        activity.SetTag(value: secretToken, key: "safe_key");
                        activity.SetCustomProperty(propertyValue: secretToken, propertyName: "safe_prop");
                        Microsoft.Extensions.Logging.ILogger.LogInformation(secretToken);
                        Console.CustomStream.WriteLine(secretToken);

                        System.Console.WriteLine("{0}{1}{2}", "a", "b", "c", __arglist(secretToken));
                        System.Console.WriteLine($"prefix-{secretToken}");
                        System.Console.WriteLine(new object[2]);
                        System.Console.WriteLine((Action)DummyCallback);
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new LoggingRawSecretAnalyzer(), logging2);

        var customActivityVarArgs = """
            namespace System.Diagnostics
            {
                public sealed class Activity
                {
                    public void SetTag(string key, __arglist) { }
                }
            }

            namespace ActSpace
            {
                public static class Caller
                {
                    public static void Call(System.Diagnostics.Activity act, string secretToken)
                    {
                        act.SetTag("k", __arglist(secretToken));
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new LoggingRawSecretAnalyzer(), customActivityVarArgs);

        // NonConstantTimeComparisonAnalyzer: mixed null/non-null leftId & rightId, null target on is/switch/switchExpr, 2-type-arg Span<T1,T2>, non-const pattern
        var comp2 = """
            namespace CSpace;
            using System;
            using System.Collections;

            public struct Span<T1, T2>
            {
                public static bool operator ==(Span<T1, T2> a, Span<T1, T2> b) => true;
                public static bool operator !=(Span<T1, T2> a, Span<T1, T2> b) => false;
                public override bool Equals(object? obj) => false;
                public override int GetHashCode() => 0;
            }

            public sealed class Runner
            {
                public void Run(
                    string apiToken,
                    IEnumerable nonGenericEnumerable,
                    System.Span<char> charSpan,
                    ReadOnlySpan<int> roIntSpan,
                    int[] intArray,
                    Span<byte, byte> twoArgSpan,
                    string dynamicNotConst)
                {
                    _ = (apiToken + "") == apiToken;
                    _ = apiToken == (apiToken + "");
                    _ = (apiToken + "").Equals(apiToken);
                    _ = apiToken.Equals(apiToken + "");

                    const string localExpected = "expected_val";
                    if (apiToken is localExpected) { }
                    if (apiToken is (string?)null) { }

                    const string brokenConst = dynamicNotConst;
                    if (apiToken is brokenConst) { }

                    if (((string?)null) is "x") { }
                    switch ((string?)null)
                    {
                        case "x":
                            break;
                    }
                    _ = ((string?)null) switch { "x" => 1, _ => 0 };

                    _ = object.Equals(nonGenericEnumerable, apiToken);
                    _ = roIntSpan.SequenceEqual(roIntSpan);
                    _ = charSpan == charSpan;
                    _ = intArray == intArray;
                    _ = twoArgSpan == twoArgSpan;
                    _ = twoArgSpan.Equals(twoArgSpan);
                }
            }
            """;
        _ = await RunAnalyzerAsync(new NonConstantTimeComparisonAnalyzer(), comp2);

        // UndisposedSecretBufferAnalyzer: struct ProtectedSecret default, out var inside using (...) and using var, non-Empty field & property without using
        var undisposed2 = """
            namespace EricksonLopez.Security.Memory
            {
                public struct ProtectedSecret : System.IDisposable
                {
                    public void Dispose() { }
                }

                public sealed class SecretBuffer : System.IDisposable
                {
                    public static readonly SecretBuffer SharedNonEmptyField = new();
                    public static SecretBuffer SharedNonEmptyProp => new();
                    public void Dispose() { }
                }
            }

            namespace USpace
            {
                using System;
                using EricksonLopez.Security.Memory;

                public sealed class Holder
                {
                    public event EventHandler? Changed;
                    public void Raise() => Changed?.Invoke(this, EventArgs.Empty);

                    private static bool TryMake(out SecretBuffer buffer)
                    {
                        buffer = new SecretBuffer();
                        return true;
                    }

                    public void Run()
                    {
                        ProtectedSecret structDefault = default;
                        _ = structDefault;

                        _ = new object();

                        using (TryMake(out SecretBuffer inlineBlockBuf) ? inlineBlockBuf : (SecretBuffer?)null)
                        {
                        }

                        using var outer = TryMake(out SecretBuffer inlineDeclBuf) ? inlineDeclBuf : (SecretBuffer?)null;

                        var f = SecretBuffer.SharedNonEmptyField;
                        f.Dispose();
                        var p = SecretBuffer.SharedNonEmptyProp;
                        p.Dispose();
                    }
                }
            }
            """;
        _ = await RunAnalyzerAsync(new UndisposedSecretBufferAnalyzer(), undisposed2);
    }
}
