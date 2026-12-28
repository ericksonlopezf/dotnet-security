// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Policies;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using Xunit;

public sealed class AbstractionsMutationKillTests
{
    [Fact]
    public void AuthenticatedContext_BoundariesAndWireEncoding_KillMutants()
    {
        // ForTenant allows ':' (forbidColon: false), unlike FromPurpose/bindings
        var withColon = AuthenticatedContext.ForTenant("urn:tenant:1");
        Encoding.UTF8.GetString(withColon.Span).Should().Be("tenant:urn:tenant:1");

        // FromSegments exact error messages & 65536-byte boundary
        ((Action)(() => AuthenticatedContext.FromSegments()))
            .Should().Throw<ArgumentException>().Which.Message.Should().Contain("At least one context segment");
        ((Action)(() => AuthenticatedContext.FromSegments("a", null!)))
            .Should().Throw<ArgumentException>().Which.Message.Should().Contain("null");
        ((Action)(() => AuthenticatedContext.FromSegments(new string('a', 65530))))
            .Should().Throw<ArgumentException>().Which.Message.Should().Contain("65,536");

        // Exact 65536 total bytes: 4 (segmentCount) + 4 (len prefix) + 65528 (utf8 payload) = 65536
        var exact = AuthenticatedContext.FromSegments(new string('a', 65528));
        exact.Span.Length.Should().Be(65536);
        BinaryPrimitives.ReadInt32LittleEndian(exact.Span[..4]).Should().Be(1);
        BinaryPrimitives.ReadInt32LittleEndian(exact.Span.Slice(4, 4)).Should().Be(65528);

        var twoSegs = AuthenticatedContext.FromSegments("ab", "cde");
        BinaryPrimitives.ReadInt32LittleEndian(twoSegs.Span[..4]).Should().Be(2);
    }

    [Fact]
    public void SecurityErrorAndPermissionSnapshot_SanitizationAndCanonicalHash_AreExact()
    {
        // SecurityError SanitizeCore boundaries via ClientIpNotAllowed (space 0x20 allowed; <0x20 and 0x7F replaced; exact 512-char text preserved)
        var exact512 = new string('x', 512);
        var errText = SecurityError.ClientIpNotAllowed(exact512);
        errText.Description.Should().Be(exact512);

        var errSp = SecurityError.ClientIpNotAllowed("ok 1");
        errSp.Description.Should().Be("ok 1");

        var errCtrl = SecurityError.ClientIpNotAllowed(new string(new[] { 'a', (char)0x1F, 'b', (char)0x7F, 'c' }));
        errCtrl.Description.Should().Be("a_b_c");

        // PermissionSnapshot empty sets & ComputePermissionsHash null guard + ascending sort order
        ((Action)(() => PermissionSnapshot.ComputePermissionsHash(null!)))
            .Should().Throw<ArgumentNullException>();

        var baselineInactive = PermissionSnapshot.Create(false, false, null, null, null);
        var emptySnap = PermissionSnapshot.Create(true, true, null, Array.Empty<string>(), null);
        emptySnap.Permissions.Should().BeSameAs(baselineInactive.Permissions);
        emptySnap.StepUpPermissions.Should().BeSameAs(baselineInactive.StepUpPermissions);

        var expectedHash = Convert.ToHexString(SHA256.HashData("1:a\n1:z\n"u8)).ToLowerInvariant();
        PermissionSnapshot.ComputePermissionsHash(["z", "a"]).Should().Be(expectedHash);
    }

    [Fact]
    public void PoliciesAndKeyDescriptor_ExactBounds_AreVerified()
    {
        // TokenPolicy: even 30 hex (15B < 16 -> fail), odd 23 hex (Floor(23*3/4)=17B -> pass), non-hex 22 chars (16B -> pass)
        var tokPol = new TokenPolicy(MinimumByteLength: 16);
        tokPol.Validate(new OpaqueToken("0123456789abcdef0123456789abcd")).IsFailure.Should().BeTrue();
        tokPol.Validate(new OpaqueToken("0123456789abcdef0123456")).IsSuccess.Should().BeTrue();
        tokPol.Validate(new OpaqueToken(new string('g', 22))).IsSuccess.Should().BeTrue();

        // PasswordPolicy bounds: MinimumLength=1 valid, MaximumLength==MinimumLength valid, MaxConsecutiveRepeatedChars at index 1
        var minOne = new PasswordPolicy(1, 1, RequireDigit: false, RequireUppercase: false, RequireLowercase: false, RequireNonAlphanumeric: false, MaxConsecutiveRepeatedChars: 0);
        minOne.Validate("a").IsSuccess.Should().BeTrue();

        var repeatOne = new PasswordPolicy(2, 10, RequireDigit: false, RequireUppercase: false, RequireLowercase: false, RequireNonAlphanumeric: false, MaxConsecutiveRepeatedChars: 1);
        repeatOne.Validate("aa").IsFailure.Should().BeTrue();
        repeatOne.Validate("ab").IsSuccess.Should().BeTrue();

        var badBounds = new PasswordPolicy(0, 10).Validate("x");
        badBounds.IsFailure.Should().BeTrue();
        badBounds.Error.Description.Should().Contain("bounds are invalid");

        // RsaPublicKeyDescriptor validation guards
        var regAt = DateTimeOffset.UtcNow;
        ((Action)(() => _ = new RsaPublicKeyDescriptor("", new byte[] { 1 }, new byte[] { 1 }, "AQ", "AQ", regAt))).Should().Throw<ArgumentException>();
        ((Action)(() => _ = new RsaPublicKeyDescriptor("k", null!, new byte[] { 1 }, "AQ", "AQ", regAt))).Should().Throw<ArgumentNullException>();
        ((Action)(() => _ = new RsaPublicKeyDescriptor("k", new byte[] { 1 }, null!, "AQ", "AQ", regAt))).Should().Throw<ArgumentNullException>();
        ((Action)(() => _ = new RsaPublicKeyDescriptor("k", new byte[] { 1 }, new byte[] { 1 }, " ", "AQ", regAt))).Should().Throw<ArgumentException>();
        ((Action)(() => _ = new RsaPublicKeyDescriptor("k", new byte[] { 1 }, new byte[] { 1 }, "AQ", " ", regAt))).Should().Throw<ArgumentException>();
    }

    [Fact]
    public async Task PrimitivesJsonConvertersAndApiKeyValidator_EdgeCases_AreVerified()
    {
        // PasswordHash, OpaqueToken, SecurityStamp default/null equality & GetHashCode & non-zero random fills
        var ph = new PasswordHash("hash-1");
        var phDefault = default(PasswordHash);
        ph.Equals(phDefault).Should().BeFalse();
        phDefault.Equals(ph).Should().BeFalse();
        phDefault.GetHashCode().Should().Be(0);
        ph.GetHashCode().Should().NotBe(0);

        var ot = new OpaqueToken("tok-1");
        var otDefault = default(OpaqueToken);
        ot.Equals(otDefault).Should().BeFalse();
        otDefault.Equals(ot).Should().BeFalse();

        var st = SecurityStamp.New();
        st.Value.Should().NotBeNullOrWhiteSpace();
        st.Equals(default).Should().BeFalse();
        default(SecurityStamp).Equals(st).Should().BeFalse();

        ApiKeyId.New().Value.Should().NotBeNullOrWhiteSpace();
        KeyIdentifier.New().Value.Should().NotBeNullOrWhiteSpace();

        // JSON converters reject empty/redacted with non-empty message, serialize non-empty cleanly
        ((Action)(() => JsonSerializer.Deserialize<PasswordHash>("\"\""))).Should().Throw<JsonException>().Which.Message.Should().Contain("empty");
        ((Action)(() => JsonSerializer.Deserialize<OpaqueToken>("\"\""))).Should().Throw<JsonException>().Which.Message.Should().Contain("empty");
        JsonSerializer.Serialize(ph).Should().NotBeNullOrWhiteSpace();
        JsonSerializer.Serialize(ot).Should().NotBeNullOrWhiteSpace();

        // WireFormat invalid enum throws non-empty message
        ((Action)(() => ((AuthenticationAssuranceLevel)99).ToWireCode()))
            .Should().Throw<ArgumentOutOfRangeException>().Which.Message.Should().Contain("assurance level");
        ((Action)(() => ((SecurityPlane)99).ToWireCode()))
            .Should().Throw<ArgumentOutOfRangeException>().Which.Message.Should().Contain("security plane");

        // IApiKeyValidator default interface method handles failure, empty AllowedCidrs, and non-empty AllowedCidrs
        var unrestricted = new ApiKey(new ApiKeyId("sk_1"), "o", "n", "sk_", "hash", DateTimeOffset.UtcNow);
        IApiKeyValidator okValidator = new StubApiKeyValidator(Result<ApiKey>.Success(unrestricted));
        (await okValidator.ValidateApiKeyAsync("k", IPAddress.Loopback)).IsSuccess.Should().BeTrue();

        var restricted = unrestricted with { AllowedCidrs = ["10.0.0.0/8"] };
        IApiKeyValidator restrictedValidator = new StubApiKeyValidator(Result<ApiKey>.Success(restricted));
        (await restrictedValidator.ValidateApiKeyAsync("k", null)).Error.Code.Should().Be("Security.ClientIpRejected");
        (await restrictedValidator.ValidateApiKeyAsync("k", IPAddress.Parse("192.168.1.1"))).Error.Code.Should().Be("Security.ClientIpNotAllowed");
        (await restrictedValidator.ValidateApiKeyAsync("k", IPAddress.Parse("::ffff:10.0.0.5"))).IsSuccess.Should().BeTrue();
    }

    private sealed class StubApiKeyValidator(Result<ApiKey> result) : IApiKeyValidator
    {
        public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(string plaintextApiKey, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(result);
    }
}
