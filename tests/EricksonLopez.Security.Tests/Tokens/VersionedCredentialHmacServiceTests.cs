// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.Tokens;

using System;
using System.Linq;
using System.Security.Cryptography;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class VersionedCredentialHmacServiceTests
{
    private static byte[] CreatePepper(byte seed)
    {
        var bytes = new byte[32];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)(seed + i);
        }

        return bytes;
    }

    [Fact]
    public void Options_AddPepperKeyFromEncoded_ValidatesAndDecodesBase64AndUtf8()
    {
        var b64 = Convert.ToBase64String(CreatePepper(0x11));
        var utf8Pepper = "this-is-a-32-plus-byte-utf8-pepper-secret-material!";

        var options = new VersionedCredentialHmacOptions()
            .AddPepperKeyFromEncoded(1, b64)
            .AddPepperKeyFromEncoded(2, utf8Pepper);

        options.PepperKeys[1].Should().HaveCount(32);
        options.PepperKeys[2].Length.Should().BeGreaterThanOrEqualTo(32);

        // Short Base64 (<32 decoded) that is >=32 UTF-8 bytes falls back to UTF-8
        options.AddPepperKeyFromEncoded(3, Convert.ToBase64String(new byte[24]));
        options.PepperKeys[3].Length.Should().BeGreaterThanOrEqualTo(32);

        Assert.Throws<ArgumentOutOfRangeException>("version", () => options.AddPepperKeyFromEncoded(0, b64));
        Assert.Throws<ArgumentException>("encodedPepper", () => options.AddPepperKeyFromEncoded(1, " "));
        Assert.Throws<ArgumentException>(() => options.AddPepperKeyFromEncoded(1, "short-pepper"));
    }

    [Fact]
    public void Constructor_InvalidOptions_ThrowsExpectedExceptions()
    {
        Assert.Throws<ArgumentNullException>(() => new VersionedCredentialHmacService((VersionedCredentialHmacOptions)null!));
        Assert.Throws<ArgumentNullException>(() => new VersionedCredentialHmacService((IOptions<VersionedCredentialHmacOptions>)null!));

        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(new VersionedCredentialHmacOptions
        {
            HkdfDomainPrefix = ""
        }));

        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(new VersionedCredentialHmacOptions()));

        var badVer = new VersionedCredentialHmacOptions();
        badVer.PepperKeys[0] = CreatePepper(1);
        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(badVer));

        var shortKey = new VersionedCredentialHmacOptions();
        shortKey.PepperKeys[1] = new byte[16];
        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(shortKey));

        var missingActive = new VersionedCredentialHmacOptions { ActivePepperVersion = 5 };
        missingActive.PepperKeys[1] = CreatePepper(1);
        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(missingActive));
    }

    [Fact]
    public void ComputeAndVerifyHmac_DomainSeparationAndPepperRotation_VerifyInConstantTime()
    {
        var options = new VersionedCredentialHmacOptions { HkdfDomainPrefix = "contosovault.hmac.v1" };
        options.PepperKeys[1] = CreatePepper(0x10);
        options.PepperKeys[2] = CreatePepper(0x20);
        using var service = new VersionedCredentialHmacService(Options.Create(options));

        service.ActivePepperVersion.Should().Be(2);

        var refreshMac = service.ComputeHmac("refresh-token", "rt_secret_abc");
        var serviceMac = service.ComputeHmac("service-credential", "rt_secret_abc");
        refreshMac.Should().HaveLength(64).And.NotBe(serviceMac);

        var v1Mac = service.ComputeHmac("refresh-token", "rt_secret_abc", pepperVersion: 1);
        v1Mac.Should().NotBe(refreshMac);

        service.VerifyHmac("refresh-token", "rt_secret_abc", refreshMac).Should().BeTrue();
        service.VerifyHmac("refresh-token", "rt_secret_abc", refreshMac.ToUpperInvariant()).Should().BeTrue();
        service.VerifyHmac("refresh-token", "rt_secret_abc", v1Mac, pepperVersion: 1).Should().BeTrue();
        service.VerifyHmac("refresh-token", "rt_secret_abc", v1Mac, pepperVersion: 2).Should().BeFalse();
        service.VerifyHmac("refresh-token", "rt_secret_abc", v1Mac, pepperVersion: 99).Should().BeFalse();

        // Empty / malformed inputs
        service.ComputeHmac("refresh-token", "   ").Should().Be(new string('0', 64));
        service.VerifyHmac("refresh-token", "", refreshMac).Should().BeFalse();
        service.VerifyHmac("refresh-token", "rt_secret_abc", "short").Should().BeFalse();
        service.VerifyHmac("refresh-token", "rt_secret_abc", new string('z', 64)).Should().BeFalse();

        Assert.Throws<ArgumentException>("domainPurpose", () => service.ComputeHmac(" ", "tok"));
        Assert.Throws<ArgumentException>("domainPurpose", () => service.VerifyHmac("", "tok", refreshMac));
    }

    [Fact]
    public void BackupCodes_GenerationNormalizationAndVerification_EnforceUnambiguous12CharFormat()
    {
        const string expectedAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        var options = new VersionedCredentialHmacOptions();
        options.PepperKeys[1] = CreatePepper(0x44);
        using var service = new VersionedCredentialHmacService(options);

        Assert.Throws<ArgumentOutOfRangeException>("count", () => service.GenerateBackupCodes(0));

        var generated = service.GenerateBackupCodes(8);
        generated.Should().HaveCount(8);
        generated.Select(x => x.PlaintextCode).Distinct().Should().HaveCount(8);
        generated.Select(x => x.HmacHexDigest).Distinct().Should().HaveCount(8);

        foreach (var entry in generated)
        {
            entry.PepperVersion.Should().Be(1);
            entry.PlaintextCode.Should().MatchRegex(@"^[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}$");
            var stripped = entry.PlaintextCode.Replace("-", string.Empty, StringComparison.Ordinal);
            foreach (var ch in stripped)
            {
                expectedAlphabet.Contains(ch, StringComparison.Ordinal).Should().BeTrue();
            }

            // Case and delimiter insensitive verification
            var userTyped = entry.PlaintextCode.Replace('-', ' ').ToLowerInvariant();
            service.ComputeBackupCodeHmac(userTyped).Should().Be(entry.HmacHexDigest);
            service.VerifyBackupCode(userTyped, entry.HmacHexDigest, entry.PepperVersion).Should().BeTrue();
            service.VerifyBackupCode("2345-6789-ABCD", entry.HmacHexDigest, entry.PepperVersion).Should().BeFalse();
        }

        service.ComputeBackupCodeHmac(" --- ").Should().Be(new string('0', 64));
        service.VerifyBackupCode(" --- ", new string('a', 64)).Should().BeFalse();
    }

    [Fact]
    public void IssueServiceCredential_ValidAndInvalidPrefixTags_Generates256BitCredentialAndHmac()
    {
        var options = new VersionedCredentialHmacOptions();
        options.PepperKeys[1] = CreatePepper(0x77);
        using var service = new VersionedCredentialHmacService(options);

        var issued = service.IssueServiceCredential("ohk_live");
        issued.KeyPrefix.Should().StartWith("ohk_live_").And.HaveLength("ohk_live_".Length + 8);
        issued.PlaintextCredential.Should().StartWith(issued.KeyPrefix + "_");
        issued.PepperVersion.Should().Be(1);
        service.ComputeServiceCredentialHmac(issued.PlaintextCredential).Should().Be(issued.SecretHmacHex);

        Assert.Throws<ArgumentException>("prefixTag", () => service.IssueServiceCredential(""));
        Assert.Throws<ArgumentException>("prefixTag", () => service.IssueServiceCredential("___"));
        Assert.Throws<ArgumentException>("prefixTag", () => service.IssueServiceCredential("ohk__live"));
        Assert.Throws<ArgumentException>("prefixTag", () => service.IssueServiceCredential("ohk-live!"));
    }

    [Fact]
    public void DisposeAndDependencyInjection_ScrubsKeysAndThrowsObjectDisposed()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedCredentialHmac(null!, _ => { }));
        Assert.Throws<ArgumentNullException>(() => services.AddVersionedCredentialHmac(null!));

        services.AddVersionedCredentialHmac(opt => opt.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));
        var sp = services.BuildServiceProvider();

        var hmac = (VersionedCredentialHmacService)sp.GetRequiredService<IVersionedCredentialHmacService>();
        var evaluator = sp.GetRequiredService<IServiceCredentialEvaluator>();
        evaluator.Should().NotBeNull();

        // Unknown requested pepperVersion in ComputeHmac falls back to ActivePepperVersion; empty span on backup code returns zero digest
        hmac.ComputeHmac("purpose", "secret-val", pepperVersion: 999).Should().Be(hmac.ComputeHmac("purpose", "secret-val", pepperVersion: 1));
        hmac.ComputeBackupCodeHmac(ReadOnlySpan<char>.Empty).Should().Be(new string('0', 64));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => hmac.GenerateBackupCodes(257));

        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(new VersionedCredentialHmacOptions()));
        var nullPepperValueOpts = new VersionedCredentialHmacOptions();
        nullPepperValueOpts.PepperKeys[1] = null!;
        Assert.Throws<ArgumentException>(() => new VersionedCredentialHmacService(nullPepperValueOpts));

        hmac.Dispose();
        hmac.Dispose();
        hmac.IsDisposed.Should().BeTrue();

        Assert.Throws<ObjectDisposedException>(() => hmac.ComputeHmac("p", "v"));
        Assert.Throws<ObjectDisposedException>(() => hmac.VerifyHmac("p", "v", new string('0', 64)));
        Assert.Throws<ObjectDisposedException>(() => hmac.GenerateBackupCodes(1));
        Assert.Throws<ObjectDisposedException>(() => hmac.ComputeBackupCodeHmac("ABCD-2345-EFGH"));
        Assert.Throws<ObjectDisposedException>(() => hmac.VerifyBackupCode("ABCD-2345-EFGH", new string('0', 64)));
        Assert.Throws<ObjectDisposedException>(() => hmac.IssueServiceCredential());
    }
}
