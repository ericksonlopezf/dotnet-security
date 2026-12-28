// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests;

using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Passwords;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class BoundedPasswordHasherConcurrencyTests
{
    [Fact]
    public async Task HashPasswordAsync_BurstOfConcurrentRequests_NeverExceedsMaxConcurrency()
    {
        var slowInner = new SlowTestPasswordHasher(TimeSpan.FromMilliseconds(45));
        using var bounded = new BoundedPasswordHasher(
            slowInner,
            new BoundedPasswordHasherOptions
            {
                MaxConcurrency = 2,
                AcquireTimeout = TimeSpan.FromSeconds(5)
            });

        var tasks = Enumerable.Range(0, 8)
            .Select(i => bounded.HashPasswordAsync($"P@ssw0rd-{i}").AsTask())
            .ToArray();

        var hashes = await Task.WhenAll(tasks);

        hashes.Should().HaveCount(8);
        slowInner.PeakConcurrency.Should().BeLessThanOrEqualTo(2);
        bounded.AvailableSlots.Should().Be(2);
    }

    [Fact]
    public async Task VerifyPasswordAsync_WhenConcurrencyGateSaturatedBeyondTimeout_ThrowsTimeoutException()
    {
        var slowInner = new SlowTestPasswordHasher(TimeSpan.FromMilliseconds(600));
        using var bounded = new BoundedPasswordHasher(
            slowInner,
            new BoundedPasswordHasherOptions
            {
                MaxConcurrency = 1,
                AcquireTimeout = TimeSpan.FromMilliseconds(30)
            });

        var blockingTask = Task.Factory.StartNew(
            () => bounded.HashPassword("saturate-slot"),
            default,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);

        var spinDeadline = DateTime.UtcNow.AddSeconds(5);
        while (bounded.AvailableSlots > 0 && DateTime.UtcNow < spinDeadline)
        {
            await Task.Delay(5);
        }

        bounded.AvailableSlots.Should().Be(0);

        var act = async () => await bounded.VerifyPasswordAsync("candidate", "$argon2id$v=19$hash:candidate");

        await act.Should().ThrowAsync<TimeoutException>();
        await blockingTask;
    }

    [Fact]
    public async Task AddBoundedArgon2PasswordHasher_RegistersIAsyncPasswordHasherAndIPasswordHasher()
    {
        var services = new ServiceCollection();
        services.AddBoundedArgon2PasswordHasher(
            configure: opts => opts.MaxConcurrency = 2);

        await using var provider = services.BuildServiceProvider();
        var asyncHasher = provider.GetRequiredService<IAsyncPasswordHasher>();
        var syncHasher = provider.GetRequiredService<IPasswordHasher>();

        asyncHasher.Should().BeSameAs(syncHasher);
        var hash = await asyncHasher.HashPasswordAsync("CorrectHorseBatteryStaple!99");
        var verify = await asyncHasher.VerifyPasswordAsync("CorrectHorseBatteryStaple!99", hash);
        verify.Should().Be(PasswordVerificationResult.Success);
    }
}
