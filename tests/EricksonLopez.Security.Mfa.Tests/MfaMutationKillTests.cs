// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

public sealed class MfaMutationKillTests
{
    [Fact]
    public void Base32Encoding_BoundaryLengthsLowercaseWhitespaceAndBitMasks_KillSurvivingMutants()
    {
        // Exact MaxBase32InputLength (2048) succeeds
        var exact2048 = new string('A', 2048);
        Base32Encoding.TryDecode(exact2048, out var decoded2048).Should().BeTrue();
        decoded2048.Length.Should().Be(1280);

        // DecodeLenient tolerates non-zero pad bits (unlike ignorePaddingBits: false)
        Base32Encoding.TryDecode("MZXR", out _, ignorePaddingBits: false).Should().BeFalse();
        Base32Encoding.DecodeLenient("MZXR").Should().NotBeEmpty();

        // Lowercase boundary 'a' and 'z', uppercase fast path, and whitespace stripping
        Base32Encoding.FromBase32String("aaaaaaaa").Should().Equal(Base32Encoding.FromBase32String("AAAAAAAA"));
        Base32Encoding.FromBase32String("zzzzzzzz").Should().Equal(Base32Encoding.FromBase32String("ZZZZZZZZ"));
        Base32Encoding.FromBase32String("AA AA\tAA\nAA").Should().Equal(Base32Encoding.FromBase32String("AAAAAAAA"));
        Base32Encoding.FromBase32String("MZXW6===").Should().NotBeEmpty();

        // Leading lowercase after uppercase hits StripWhitespace loop scan (vs index 0)
        Base32Encoding.FromBase32String("AAAAAAAa").Should().Equal(Base32Encoding.FromBase32String("AAAAAAAA"));

        // Non-canonical char right outside [a,z] like '`' or '{' fails cleanly instead of falling through
        Base32Encoding.TryDecode("AAAAAAA`", out _).Should().BeFalse();
        Base32Encoding.TryDecode("AAAAAAA{", out _).Should().BeFalse();

        // FormatException messages
        var exOnlyPad = Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("========"));
        exOnlyPad.Message.Should().Contain("solely of '=' padding");

        var exMidPad = Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6=AA"));
        exMidPad.Message.Should().Contain("inside encoded body");

        var exPadLen = Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y=="));
        exPadLen.Message.Should().Contain("padding length");

        // Unpadded 4-char Base32 ("MZXW": bitsLeft=4, buffer=4=0b0100) kills (1u<<bitsLeft)+1u (=17=0b10001)
        Base32Encoding.TryDecode("MZXW", out _, ignorePaddingBits: false).Should().BeFalse();

        // byteCount == 0 with ignorePaddingBits: true returns false ("A=======")
        Base32Encoding.TryDecode("A=======", out _, ignorePaddingBits: true).Should().BeFalse();
    }

    [Fact]
    public async Task InMemoryTotpReplayStore_TryAddAsyncWhitespaceKey_ThrowsArgumentException()
    {
        var store = new InMemoryTotpReplayStore();
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryAddAsync("   ", DateTimeOffset.UtcNow).AsTask());
    }

    [Fact]
    public void RecoveryCodeGenerator_BoundariesMessagesAndForgedHexNibbles_KillSurvivingMutants()
    {
        var exPepperCtor = Assert.Throws<ArgumentException>(() => new RecoveryCodeGenerator(ReadOnlySpan<byte>.Empty));
        exPepperCtor.Message.Should().Contain("Pepper key cannot be empty");

        var exHashPepper = Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode("CODE1234", ReadOnlySpan<byte>.Empty));
        exHashPepper.Message.Should().Contain("Pepper key cannot be empty");

        var exVerifyPepper = Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.VerifyCode("CODE1234", new string('0', 64), ReadOnlySpan<byte>.Empty));
        exVerifyPepper.Message.Should().Contain("Pepper key cannot be empty");

        var exConsumeNull1 = Assert.Throws<ArgumentNullException>(() => RecoveryCodeGenerator.TryConsumeCode("CODE1234", null!));
        exConsumeNull1.ParamName.Should().Be("remainingStoredHashes");

        var exConsumeNull2 = Assert.Throws<ArgumentNullException>(() => RecoveryCodeGenerator.TryConsumeCode("CODE1234", null!, new byte[] { 1 }));
        exConsumeNull2.ParamName.Should().Be("remainingStoredHashes");

        var exConsumePepper = Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.TryConsumeCode("CODE1234", new List<string>(), ReadOnlySpan<byte>.Empty));
        exConsumePepper.Message.Should().Contain("Pepper key cannot be empty");

        using var gen = new RecoveryCodeGenerator();
        // Exact MaxBatchCount (1000) and MaxCodeLength (64) succeed
        gen.GenerateCodes(count: RecoveryCodeGenerator.MaxBatchCount, codeLength: RecoveryCodeGenerator.MaxCodeLength).Length.Should().Be(1000);

        var exBatch = Assert.Throws<ArgumentOutOfRangeException>(() => gen.GenerateCodes(count: RecoveryCodeGenerator.MaxBatchCount + 1));
        exBatch.Message.Should().Contain("1000");

        var exMaxLen = Assert.Throws<ArgumentOutOfRangeException>(() => gen.GenerateCodes(count: 1, codeLength: RecoveryCodeGenerator.MaxCodeLength + 1));
        exMaxLen.Message.Should().Contain("64 characters");

        // Exact MaxInputCodeLength (256) succeeds on HashCode, VerifyCode, TryConsumeCode
        var code256 = new string('A', 256);
        var hash256 = RecoveryCodeGenerator.HashCode(code256);
        RecoveryCodeGenerator.VerifyCode(code256, hash256).Should().BeTrue();
        var list256 = new List<string> { hash256 };
        RecoveryCodeGenerator.TryConsumeCode(code256, list256).Should().BeTrue();
        RecoveryCodeGenerator.TryConsumeCode("   ", new List<string> { hash256 }).Should().BeFalse();

        var exOver256 = Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode(new string('A', 257)));
        exOver256.Message.Should().Contain("maximum allowed length");

        var exNoValid = Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode("--- ---"));
        exNoValid.Message.Should().Contain("no valid characters");

        // Invalid hex forgery tests targeting TryDecodeHexConstantTime bitmasks (&=, ^=, hi & lo, ~validMask & +1)
        // Find a code whose SHA-256 hex digest contains '1' at an even index and '1' at an odd index
        string? targetCode = null;
        string? targetHash = null;
        for (var i = 0; i < 10_000; i++)
        {
            var c = $"RECOVERY-HEX-{i}";
            var h = RecoveryCodeGenerator.HashCode(c);
            if (h[0] == '1' && h[3] == '1')
            {
                targetCode = c;
                targetHash = h;
                break;
            }
        }

        targetCode.Should().NotBeNull();
        // Replace nibble '1' at index 0 and index 3 with 'g' (nibble 1 if &+1 mutant) -> kills &=, ^=, hi & lo, and +1
        var charsForgedBoth = targetHash!.ToCharArray();
        charsForgedBoth[0] = 'g';
        charsForgedBoth[3] = 'g';
        RecoveryCodeGenerator.VerifyCode(targetCode!, new string(charsForgedBoth)).Should().BeFalse();

        var charsForgedOne = targetHash.ToCharArray();
        charsForgedOne[0] = 'g';
        RecoveryCodeGenerator.VerifyCode(targetCode!, new string(charsForgedOne)).Should().BeFalse();

        var charsForgedOdd = targetHash.ToCharArray();
        charsForgedOdd[3] = 'g';
        RecoveryCodeGenerator.VerifyCode(targetCode!, new string(charsForgedOdd)).Should().BeFalse();

        // Pick a code whose SHA-256 hex starts with "f0" or has "f" at even index & "0" at next odd index, plus two "f" nibbles
        string? fZeroCode = null;
        string? fZeroHash = null;
        for (var i = 0; i < 20_000; i++)
        {
            var c = $"RECOVERY-F0-{i}";
            var h = RecoveryCodeGenerator.HashCode(c);
            if (h[0] == 'f' && h[1] == '0' && h[2] == 'f')
            {
                fZeroCode = c;
                fZeroHash = h;
                break;
            }
        }

        fZeroCode.Should().NotBeNull();
        // 'g' parses as 0xF nibble in mutant (hi & 0x0F == 15 == 'f'), paired with '0' (0x00) -> kills (hi & lo) AND (invalidMask &= ...)
        var forgedF0 = "g" + fZeroHash![1..];
        RecoveryCodeGenerator.VerifyCode(fZeroCode!, forgedF0).Should().BeFalse();

        // Two 'g' nibbles at even indexes 0 and 2 -> (-1 ^ -1 == 0) kills (invalidMask ^= hi | lo)
        var fTwoArr = fZeroHash.ToCharArray();
        fTwoArr[0] = 'g';
        fTwoArr[2] = 'g';
        RecoveryCodeGenerator.VerifyCode(fZeroCode!, new string(fTwoArr)).Should().BeFalse();
    }

    [Fact]
    public async Task TotpServiceAndOptions_BoundariesMessagesAndCorruptedState_KillSurvivingMutants()
    {
        var opts = new TotpOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => opts.Digits = 7).Message.Should().Contain("6 or 8");
        Assert.Throws<ArgumentOutOfRangeException>(() => opts.PeriodSeconds = 14).Message.Should().Contain("15 and 300");
        Assert.Throws<ArgumentOutOfRangeException>(() => opts.Algorithm = (TotpHashAlgorithm)99).Message.Should().Contain("not supported");
        Assert.Throws<ArgumentOutOfRangeException>(() => opts.AllowedDriftSteps = 11).Message.Should().Contain("0 and 10");

        var fakeTime = new FakeTimeProvider(DateTimeOffset.Parse("2026-01-01T00:00:00Z", null, System.Globalization.DateTimeStyles.RoundtripKind));
        var svc = new TotpService(fakeTime);

        // Exact MaxSecretLengthBytes (128) succeeds; 129 fails with message
        svc.GenerateSecretKey(TotpService.MaxSecretLengthBytes).Length.Should().Be(128);
        Assert.Throws<ArgumentOutOfRangeException>(() => svc.GenerateSecretKey(TotpService.MaxSecretLengthBytes + 1))
            .Message.Should().Contain("128 bytes");

        // Null issuer/accountName throws ArgumentNullException
        Assert.Throws<ArgumentNullException>(() => svc.GenerateSetupInfo(null!, "acct"));
        Assert.Throws<ArgumentNullException>(() => svc.GenerateSetupInfo("issuer", null!));

        // Exact MinSecretLengthBytes (16) succeeds; 15 bytes fails with message
        var key16 = Base32Encoding.ToBase32String(new byte[16]);
        var key15 = Base32Encoding.ToBase32String(new byte[15]);
        svc.GenerateSetupInfo("issuer", "acct", key16).SecretKey.Should().NotBeNullOrEmpty();
        Assert.Throws<ArgumentException>(() => svc.GenerateSetupInfo("issuer", "acct", key15))
            .Message.Should().Contain("16 bytes");
        Assert.Throws<ArgumentException>(() => svc.ComputeCode(key15, fakeTime.GetUtcNow()))
            .Message.Should().Contain("16 bytes");

        Assert.Throws<ArgumentException>(() => TotpService.ComputeHotpCode(new byte[15], 0)).Message.Should().Contain("16 bytes");
        Assert.Throws<ArgumentOutOfRangeException>(() => TotpService.ComputeHotpCode(new byte[16], 0, digits: 7)).Message.Should().Contain("6 or 8");
        Assert.Throws<ArgumentOutOfRangeException>(() => TotpService.ComputeHotpCode(new byte[16], 0, digits: 6, algorithm: (TotpHashAlgorithm)99)).Message.Should().Contain("not supported");

        // VerifyCode & VerifyCodeAsync whitespace / invalid Base32 / exact 16-byte key
        svc.VerifyCode("   ", "123456").Should().BeFalse();
        svc.VerifyCode(key16, "   ").Should().BeFalse();
        svc.VerifyCode("!!!!", "123456").Should().BeFalse();

        (await svc.VerifyCodeAsync("   ", "123456")).Should().BeFalse();
        (await svc.VerifyCodeAsync(key16, "   ")).Should().BeFalse();
        (await svc.VerifyCodeAsync("!!!!", "123456")).Should().BeFalse();

        var code16 = svc.ComputeCode(key16, fakeTime.GetUtcNow());
        (await svc.VerifyCodeAsync(key16, code16, fakeTime.GetUtcNow())).Should().BeTrue();

        // Exact boundary IsValidOptions & ValidateOptionsOrThrow via corrupted TotpOptions
        static TotpOptions MutateOpt(string field, object val)
        {
            var o = new TotpOptions();
            typeof(TotpOptions).GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(o, val);
            return o;
        }

        // Valid boundaries (PeriodSeconds=15, 300; AllowedDriftSteps=0, 10) must SUCCEED
        var optP15 = new TotpOptions { PeriodSeconds = 15, AllowedDriftSteps = 0, PreventReplay = false };
        var optP300 = new TotpOptions { PeriodSeconds = 300, AllowedDriftSteps = 10, PreventReplay = false };
        var cP15 = svc.ComputeCode(key16, fakeTime.GetUtcNow(), optP15);
        var cP300 = svc.ComputeCode(key16, fakeTime.GetUtcNow(), optP300);
        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), optP15).Should().BeTrue();
        svc.VerifyCode(key16, cP300, fakeTime.GetUtcNow(), optP300).Should().BeTrue();

        // Corrupted boundary options throw expected messages in ComputeCode / GenerateSetupInfo
        var badP14 = MutateOpt("_periodSeconds", 14);
        var badP301 = MutateOpt("_periodSeconds", 301);
        var badD5 = MutateOpt("_digits", 5);
        var badDrift11 = MutateOpt("_allowedDriftSteps", 11);
        var badAlg = MutateOpt("_algorithm", (TotpHashAlgorithm)99);

        Assert.Throws<ArgumentOutOfRangeException>(() => svc.ComputeCode(key16, fakeTime.GetUtcNow(), badP14)).Message.Should().Contain("15 and 300");
        Assert.Throws<ArgumentOutOfRangeException>(() => svc.ComputeCode(key16, fakeTime.GetUtcNow(), badP301)).Message.Should().Contain("15 and 300");
        Assert.Throws<ArgumentOutOfRangeException>(() => svc.ComputeCode(key16, fakeTime.GetUtcNow(), badD5)).Message.Should().Contain("6 or 8");
        Assert.Throws<ArgumentOutOfRangeException>(() => svc.ComputeCode(key16, fakeTime.GetUtcNow(), badDrift11)).Message.Should().Contain("0 and 10");
        Assert.Throws<ArgumentOutOfRangeException>(() => svc.ComputeCode(key16, fakeTime.GetUtcNow(), badAlg)).Message.Should().Contain("not supported");

        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), badP14).Should().BeFalse();
        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), badP301).Should().BeFalse();
        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), badD5).Should().BeFalse();
        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), badDrift11).Should().BeFalse();
        svc.VerifyCode(key16, cP15, fakeTime.GetUtcNow(), badAlg).Should().BeFalse();

        // Matching-code IsValidOptions kills (|| instead of &&) and boundary mutations on PeriodSeconds / AllowedDriftSteps
        var nowSec = fakeTime.GetUtcNow().ToUnixTimeSeconds();
        var codeForP14 = TotpService.ComputeHotpCode(new byte[16], nowSec / 14, 6, TotpHashAlgorithm.Sha1);
        svc.VerifyCode(key16, codeForP14, fakeTime.GetUtcNow(), badP14).Should().BeFalse();
        (await svc.VerifyCodeAsync(key16, codeForP14, fakeTime.GetUtcNow(), badP14)).Should().BeFalse();

        var codeForD5 = TotpService.ComputeHotpCode(new byte[16], nowSec / 30, 6, TotpHashAlgorithm.Sha1)[..5];
        svc.VerifyCode(key16, codeForD5, fakeTime.GetUtcNow(), badD5).Should().BeFalse();

        // Non-zero trailing padding bits in Base32 secret must be rejected (ignorePaddingBits: false vs true)
        var raw16 = new byte[16];
        raw16[0] = 0x5A;
        var paddedB32 = Base32Encoding.ToBase32String(raw16.AsSpan(), includePadding: true).ToCharArray();
        // Last data char before '=' is index 25; change to another Base32 char differing in low pad bits
        paddedB32[25] = paddedB32[25] == 'A' ? 'B' : 'A';
        var badPadKey = new string(paddedB32);
        var codeFromBadPad = TotpService.ComputeHotpCode(Base32Encoding.DecodeLenient(badPadKey), nowSec / 30);
        var freshSvc = new TotpService(fakeTime);
        freshSvc.VerifyCode(badPadKey, codeFromBadPad, fakeTime.GetUtcNow()).Should().BeFalse();
        (await freshSvc.VerifyCodeAsync(badPadKey, codeFromBadPad, fakeTime.GetUtcNow())).Should().BeFalse();
    }
}
