// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Fakes;

using System;
using System.Threading;
using EricksonLopez.Security.Abstractions.Randomness;

/// <summary>
/// Provides a thread-safe deterministic implementation of <see cref="ICryptographicRandomNumberGenerator"/> seeded with
/// a pseudo-random generator for reproducible cryptographic tests.
/// </summary>
/// <remarks>
/// <c>WARNING — NEVER USE IN PRODUCTION (INV-24):</c> <see cref="DeterministicRandomNumberGenerator"/> emits
/// completely predictable <see cref="Random"/> sequences and destroys cryptographic security if used outside tests.
/// Instantiation automatically throws <see cref="NotSupportedException"/> when the host environment is <c>Production</c>.
/// </remarks>
public sealed class DeterministicRandomNumberGenerator : ICryptographicRandomNumberGenerator
{
    private readonly Random _random;
    private readonly Lock _sync = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="DeterministicRandomNumberGenerator"/> class with a fixed seed.
    /// </summary>
    /// <param name="seed">The deterministic random seed (defaults to 42).</param>
    /// <exception cref="NotSupportedException">The execution environment is set to Production.</exception>
    public DeterministicRandomNumberGenerator(int seed = 42)
    {
        var aspnetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var dotnetEnv = Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        if (IsProductionEnvironment(aspnetEnv) || IsProductionEnvironment(dotnetEnv))
        {
            throw new NotSupportedException("DeterministicRandomNumberGenerator is a predictable test double and is strictly prohibited in production environments.");
        }

        _random = new Random(seed);
    }

    private static bool IsProductionEnvironment(string? env) =>
        string.Equals(env, "Production", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(env, "Prod", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(env, "Live", StringComparison.OrdinalIgnoreCase);

    /// <inheritdoc />
    public void Fill(Span<byte> destination)
    {
        lock (_sync)
        {
            _random.NextBytes(destination);
        }
    }

    /// <inheritdoc />
    public int GetInt32(int fromInclusive, int toExclusive)
    {
        lock (_sync)
        {
            return _random.Next(fromInclusive, toExclusive);
        }
    }

    /// <inheritdoc />
    public byte[] GetBytes(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (count == 0)
        {
            return [];
        }

        var buffer = new byte[count];
        lock (_sync)
        {
            _random.NextBytes(buffer);
        }

        return buffer;
    }
}
