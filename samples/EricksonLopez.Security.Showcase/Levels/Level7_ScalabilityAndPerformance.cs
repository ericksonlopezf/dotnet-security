// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level7_ScalabilityAndPerformance : ILevel
{
    public int LevelNumber => 7;

    public string Title => "High-Throughput, Zero-Allocation & Bounded Concurrency";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 7: SCALABILITY, PERFORMANCE & ZERO-ALLOCATION PRIMITIVES");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[1] Zero-Allocation Span-Based In-Place Cryptographic Operations:");

        ReadOnlySpan<byte> rawPlaintext = "HighThroughputMessageBlock_0123456789"u8;
        Span<byte> aesMaterial = stackalloc byte[32];
        Span<byte> nonceDest = stackalloc byte[12];
        Span<byte> ciphertext = stackalloc byte[rawPlaintext.Length];
        Span<byte> tagDest = stackalloc byte[16];
        Span<byte> decryptedPlaintext = stackalloc byte[rawPlaintext.Length];

        CryptographicRandom.Shared.Fill(aesMaterial);
        CryptographicRandom.Shared.Fill(nonceDest);

        var engine = AesGcmEncryptionEngine.Shared;
        var encryptResult = engine.Encrypt(rawPlaintext, aesMaterial, nonceDest, ciphertext, tagDest);
        var decryptResult = engine.Decrypt(ciphertext, aesMaterial, nonceDest, tagDest, default, decryptedPlaintext, out var bytesWritten);
        Console.WriteLine($"  -> Span Encrypt={encryptResult.IsSuccess} (0 Heap Allocations), Decrypt={decryptResult.IsSuccess} ({bytesWritten} bytes)");

        Console.WriteLine("\n[2] High-Concurrency Throughput Simulation (10,000 Cryptographic Operations):");

        const int iterations = 10000;
        var sw = Stopwatch.StartNew();

        await Task.Run(() =>
        {
            Parallel.For(0, iterations, _ =>
            {
                Span<byte> localMaterial = stackalloc byte[32];
                Span<byte> localNonce = stackalloc byte[12];
                Span<byte> localCt = stackalloc byte[32];
                Span<byte> localTag = stackalloc byte[16];

                CryptographicRandom.Shared.Fill(localMaterial);
                ReadOnlySpan<byte> pt = "ConcurrentMicroBenchmarkPayload!"u8;
                engine.Encrypt(pt, localMaterial, localNonce, localCt, localTag);
            });
        });

        sw.Stop();
        var opsPerSec = iterations / sw.Elapsed.TotalSeconds;
        Console.WriteLine($"  -> Executed {iterations:N0} AES-GCM operations in {sw.ElapsedMilliseconds} ms ({opsPerSec:N0} ops/sec)");

        Console.WriteLine("\n[3] BoundedPasswordHasher — OOM-Safe KDF Concurrency Gate:");
        var boundedServices = new ServiceCollection();
        boundedServices.AddBoundedArgon2PasswordHasher(opts =>
        {
            opts.MaxConcurrency = 2;
            opts.AcquireTimeout = TimeSpan.FromSeconds(5);
        });
        await using var boundedProvider = boundedServices.BuildServiceProvider();
        var diAsyncHasher = boundedProvider.GetRequiredService<IAsyncPasswordHasher>();

        using var boundedPbkdf2 = new BoundedPasswordHasher(
            Pbkdf2PasswordHasher.Default,
            new BoundedPasswordHasherOptions { MaxConcurrency = 2, AcquireTimeout = TimeSpan.FromSeconds(5) });

        var sampleInput = "Bounded-" + CryptographicRandom.Shared.GetUrlSafeString(12);
        var asyncDigest = await boundedPbkdf2.HashPasswordAsync(sampleInput);
        var asyncVerify = await boundedPbkdf2.VerifyPasswordAsync(sampleInput, asyncDigest);
        var syncDigest = boundedPbkdf2.HashPassword(sampleInput);
        var syncVerify = boundedPbkdf2.VerifyPassword(sampleInput, syncDigest);
        bool rehashNeeded = boundedPbkdf2.NeedsRehash(syncDigest);
        Console.WriteLine($"  -> BoundedPasswordHasher: AvailableSlots={boundedPbkdf2.AvailableSlots}, AsyncVerify={asyncVerify}, SyncVerify={syncVerify}, NeedsRehash={rehashNeeded}, DiAlgorithm={diAsyncHasher.Algorithm}");

        Console.WriteLine("\n[4] ConcurrentTokenRefreshHttpHandler — Single-Flight Auth Refresh:");
        int refreshCount = 0;
        var innerMock = new TestHttpMessageHandler("{\"ok\":true}", HttpStatusCode.OK, "application/json");
        using var refreshHandler = new ConcurrentTokenRefreshHttpHandler(
            async ct =>
            {
                Interlocked.Increment(ref refreshCount);
                return "bearer_" + CryptographicRandom.Shared.GetHexString(12);
            },
            refreshTokensAsync: _ => ValueTask.FromResult(true))
        {
            InnerHandler = innerMock,
        };
        using var httpClient = new HttpClient(refreshHandler);
        var resp = await httpClient.GetAsync("https://api.example.invalid/v1/resource");
        var httpOutcome = resp.StatusCode;
        Console.WriteLine($"  -> ConcurrentTokenRefreshHttpHandler: Status={httpOutcome}, Refreshes={refreshCount}");

        Console.WriteLine("\n[5] SecurityActivitySource & SecurityMeter (System.Diagnostics):");
        Console.WriteLine($"  -> ActivitySource: {SecurityActivitySource.SourceName} v{SecurityActivitySource.SourceVersion} ({SecurityActivitySource.Instance.Name})");
        Console.WriteLine($"  -> Meter: {SecurityMeter.MeterName} ({SecurityMeter.Instance.Name})");

        long captured = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, ml) =>
        {
            if (instrument.Meter.Name == SecurityMeter.MeterName && instrument.Name == SecurityMeter.EncryptTotal.Name)
            {
                ml.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, _, _) => captured += value);
        listener.Start();
        SecurityMeter.EncryptTotal.Add(1);
        listener.RecordObservableInstruments();
        Console.WriteLine($"  -> Captured EncryptTotal recording: {captured}");

        Console.WriteLine("\n[6] HmacSha256TokenHasher — Keyed HMAC-SHA256 Digest:");
        using var hmacAlgo = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var sampleRaw = "opaque_" + CryptographicRandom.Shared.GetUrlSafeString(16);
        var computedDigest = hmacAlgo.HashToken(sampleRaw.AsSpan());
        bool isMatchValid = hmacAlgo.VerifyToken(sampleRaw.AsSpan(), computedDigest);
        bool isTamperedMatch = hmacAlgo.VerifyToken("tampered_input".AsSpan(), computedDigest);
        Console.WriteLine($"  -> HashToken: Redacted={new Redacted<string>(computedDigest)}, VerifyMatch={isMatchValid}, VerifyTampered={isTamperedMatch}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
