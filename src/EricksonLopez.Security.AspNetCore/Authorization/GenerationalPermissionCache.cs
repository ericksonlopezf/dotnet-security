// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides a two-tier (L1 <see cref="IMemoryCache"/> + L2 <see cref="IDistributedCache"/>) permission snapshot cache
/// with atomic local generational invalidation, O(1) distributed principal/tenant epoch bumping, shared 128-stripe cross-request stampede locks,
/// length-prefixed collision-free cache keys, live evaluation bypass for delegated/impersonated sessions,
/// and strict fail-closed <see cref="PermissionSnapshot.Deny"/> fallback.
/// </summary>
public sealed class GenerationalPermissionCache : IGenerationalPermissionCache
{
    private const int LockStripeCount = 128; // Power of two for mask indexing
    private static readonly SemaphoreSlim[] SharedInFlightLocks = CreateSharedLockStripes();

    private readonly IPermissionSnapshotSource _source;
    private readonly IMemoryCache _l1Cache;
    private readonly IDistributedCache _l2Cache;
    private readonly ILogger<GenerationalPermissionCache> _logger;
    private readonly GenerationalPermissionCacheOptions _options;
    private readonly string _l1GenerationCacheKey;

    /// <summary>
    /// Initializes a new instance of the <see cref="GenerationalPermissionCache"/> class.
    /// </summary>
    /// <param name="source">The authoritative permission snapshot source.</param>
    /// <param name="l1Cache">The in-process L1 memory cache.</param>
    /// <param name="l2Cache">The distributed L2 cache.</param>
    /// <param name="options">Optional cache configuration options.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <exception cref="ArgumentNullException">Any required dependency is <see langword="null"/>.</exception>
    public GenerationalPermissionCache(
        IPermissionSnapshotSource source,
        IMemoryCache l1Cache,
        IDistributedCache l2Cache,
        IOptions<GenerationalPermissionCacheOptions>? options = null,
        ILogger<GenerationalPermissionCache>? logger = null)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _l1Cache = l1Cache ?? throw new ArgumentNullException(nameof(l1Cache));
        _l2Cache = l2Cache ?? throw new ArgumentNullException(nameof(l2Cache));
        _options = options?.Value ?? new GenerationalPermissionCacheOptions();
        _logger = logger ?? NullLogger<GenerationalPermissionCache>.Instance;

        var prefix = GetNormalizedPrefix();
        _l1GenerationCacheKey = string.Concat(prefix, ":l1:generation");
    }

    /// <inheritdoc />
    public async ValueTask<PermissionSnapshot> GetEffectiveSnapshotAsync(
        PermissionScopeKey key,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        cancellationToken.ThrowIfCancellationRequested();

        if (!key.IsValid)
        {
            return PermissionSnapshot.Deny;
        }

        // Delegated / impersonated sessions must always evaluate live against the authoritative source
        // so session revocation takes effect instantaneously and never poisons L1 or L2 caches.
        if (key.RequiresLiveEvaluation)
        {
            try
            {
                return await _source.ResolveSnapshotAsync(key, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogCritical(
                    ex,
                    "Delegated permission snapshot resolution failed for principal {PrincipalId}. Enforcing fail-closed deny snapshot.",
                    key.PrincipalId);
                return PermissionSnapshot.Deny;
            }
        }

        var prefix = GetNormalizedPrefix();
        var l1Generation = GetL1Generation();
        var scopeIdentity = BuildLengthPrefixedScopeIdentity(prefix, key);
        var l1Key = string.Concat("l1|", FormatLengthPrefixedSegment(l1Generation), "|", scopeIdentity);

        if (_l1Cache.TryGetValue(l1Key, out PermissionSnapshot? l1Hit) && l1Hit is not null)
        {
            return l1Hit;
        }

        var gate = SharedInFlightLocks[(uint)StringComparer.Ordinal.GetHashCode(scopeIdentity) & (LockStripeCount - 1)];
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Re-evaluate L1 generation and cache inside the shared cross-scope lock stripe.
            l1Generation = GetL1Generation();
            l1Key = string.Concat("l1|", FormatLengthPrefixedSegment(l1Generation), "|", scopeIdentity);

            if (_l1Cache.TryGetValue(l1Key, out l1Hit) && l1Hit is not null)
            {
                return l1Hit;
            }

            try
            {
                var trimmedPrincipal = key.PrincipalId.Trim();
                var trimmedTenant = string.IsNullOrWhiteSpace(key.TenantId) ? null : key.TenantId.Trim();

                var principalEpoch = await GetEpochAsync(BuildPrincipalEpochKey(prefix, trimmedPrincipal), cancellationToken).ConfigureAwait(false);
                var tenantEpoch = trimmedTenant is not null
                    ? await GetEpochAsync(BuildTenantEpochKey(prefix, trimmedTenant), cancellationToken).ConfigureAwait(false)
                    : "0";

                var l2Key = BuildL2CacheKeyCore(scopeIdentity, principalEpoch, tenantEpoch);

                var cachedBytes = await _l2Cache.GetAsync(l2Key, cancellationToken).ConfigureAwait(false);
                if (cachedBytes is { Length: > 0 } && TryDeserializeSnapshot(cachedBytes, out var l2Hit))
                {
                    _l1Cache.Set(l1Key, l2Hit, _options.L1Ttl);
                    return l2Hit;
                }

                var resolved = await _source.ResolveSnapshotAsync(key, cancellationToken).ConfigureAwait(false);
                var serialized = SerializeSnapshot(resolved);

                await _l2Cache.SetAsync(
                    l2Key,
                    serialized,
                    new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = _options.L2Ttl },
                    cancellationToken).ConfigureAwait(false);

                _l1Cache.Set(l1Key, resolved, _options.L1Ttl);
                return resolved;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogCritical(
                    ex,
                    "Permission snapshot resolution or L2 cache access failed for principal {PrincipalId} on plane {Plane}. Enforcing fail-closed deny snapshot.",
                    key.PrincipalId,
                    key.Plane);
                return PermissionSnapshot.Deny;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask InvalidatePrincipalAsync(string principalId, CancellationToken cancellationToken = default)
    {
        InvalidateLocalGeneration();
        if (string.IsNullOrWhiteSpace(principalId))
        {
            return;
        }

        await BumpEpochAsync(BuildPrincipalEpochKey(GetNormalizedPrefix(), principalId.Trim()), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask InvalidatePrincipalsAsync(IEnumerable<string> principalIds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalIds);
        InvalidateLocalGeneration();

        var prefix = GetNormalizedPrefix();
        foreach (var id in principalIds)
        {
            if (!string.IsNullOrWhiteSpace(id))
            {
                await BumpEpochAsync(BuildPrincipalEpochKey(prefix, id.Trim()), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask InvalidateTenantAsync(string tenantId, CancellationToken cancellationToken = default)
    {
        InvalidateLocalGeneration();
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            return;
        }

        await BumpEpochAsync(BuildTenantEpochKey(GetNormalizedPrefix(), tenantId.Trim()), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public void InvalidateLocalGeneration()
    {
        _l1Cache.Set(_l1GenerationCacheKey, GenerateEpochToken(), _options.EpochTtl);
    }

    internal static string FormatL2CacheKey(
        string keyPrefix,
        PermissionScopeKey key,
        string principalEpoch = "0",
        string tenantEpoch = "0")
    {
        var normalizedPrefix = string.IsNullOrWhiteSpace(keyPrefix) ? "sec:perms" : keyPrefix.Trim();
        var scopeIdentity = BuildLengthPrefixedScopeIdentity(normalizedPrefix, key);
        return BuildL2CacheKeyCore(scopeIdentity, principalEpoch, tenantEpoch);
    }

    private static string BuildLengthPrefixedScopeIdentity(string normalizedPrefix, PermissionScopeKey key)
    {
        var trimmedTenant = string.IsNullOrWhiteSpace(key.TenantId) ? null : key.TenantId.Trim();
        var trimmedCompany = string.IsNullOrWhiteSpace(key.CompanyId) ? null : key.CompanyId.Trim();
        var trimmedPrincipal = key.PrincipalId.Trim();

        return string.Concat(
            FormatLengthPrefixedSegment(normalizedPrefix),
            "|",
            key.Plane.ToWireCode(),
            "|",
            FormatLengthPrefixedSegment(trimmedTenant),
            "|",
            FormatLengthPrefixedSegment(trimmedCompany),
            "|",
            FormatLengthPrefixedSegment(trimmedPrincipal));
    }

    private static string BuildL2CacheKeyCore(string scopeIdentity, string principalEpoch, string tenantEpoch) =>
        string.Concat(
            "l2|v2|",
            scopeIdentity,
            "|p=",
            FormatLengthPrefixedSegment(principalEpoch),
            "|t=",
            FormatLengthPrefixedSegment(tenantEpoch));

    private static string BuildPrincipalEpochKey(string normalizedPrefix, string trimmedPrincipalId) =>
        string.Concat(
            FormatLengthPrefixedSegment(normalizedPrefix),
            "|epoch|principal|",
            FormatLengthPrefixedSegment(trimmedPrincipalId));

    private static string BuildTenantEpochKey(string normalizedPrefix, string trimmedTenantId) =>
        string.Concat(
            FormatLengthPrefixedSegment(normalizedPrefix),
            "|epoch|tenant|",
            FormatLengthPrefixedSegment(trimmedTenantId));

    private static string FormatLengthPrefixedSegment(string? segment) =>
        segment is null
            ? "~"
            : string.Concat(segment.Length.ToString(CultureInfo.InvariantCulture), ":", segment);

    private string GetNormalizedPrefix() =>
        string.IsNullOrWhiteSpace(_options.KeyPrefix) ? "sec:perms" : _options.KeyPrefix.Trim();

    private string GetL1Generation() =>
        _l1Cache.Get(_l1GenerationCacheKey) is string gen && !string.IsNullOrWhiteSpace(gen)
            ? gen
            : "0";

    private async Task<string> GetEpochAsync(string epochKey, CancellationToken ct)
    {
        var current = await _l2Cache.GetStringAsync(epochKey, ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(current) ? "0" : current;
    }

    private async Task BumpEpochAsync(string epochKey, CancellationToken ct)
    {
        await _l2Cache.SetStringAsync(
            epochKey,
            GenerateEpochToken(),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = _options.EpochTtl },
            ct).ConfigureAwait(false);
    }

    private static string GenerateEpochToken()
    {
        Span<byte> bytes = stackalloc byte[8];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static SemaphoreSlim[] CreateSharedLockStripes()
    {
        var stripes = new SemaphoreSlim[LockStripeCount];
        for (int i = 0; i < LockStripeCount; i++)
        {
            stripes[i] = new SemaphoreSlim(1, 1);
        }

        return stripes;
    }

    internal static byte[] SerializeSnapshot(PermissionSnapshot snapshot)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("pa", snapshot.IsPrincipalActive);
            writer.WriteBoolean("ca", snapshot.IsContextActive);

            writer.WriteStartArray("roles");
            foreach (var role in snapshot.RoleCodes)
            {
                writer.WriteStringValue(role);
            }
            writer.WriteEndArray();

            writer.WriteStartArray("perms");
            foreach (var perm in snapshot.Permissions)
            {
                writer.WriteStringValue(perm);
            }
            writer.WriteEndArray();

            writer.WriteStartArray("stepUp");
            foreach (var step in snapshot.StepUpPermissions)
            {
                writer.WriteStringValue(step);
            }
            writer.WriteEndArray();

            writer.WriteString("hash", snapshot.PermissionsHash);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    internal static bool TryDeserializeSnapshot(byte[] utf8Json, out PermissionSnapshot snapshot)
    {
        try
        {
            using var doc = JsonDocument.Parse(utf8Json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                snapshot = PermissionSnapshot.Deny;
                return false;
            }

            bool isPrincipalActive = root.TryGetProperty("pa", out var paProp) && paProp.ValueKind == JsonValueKind.True;
            bool isContextActive = root.TryGetProperty("ca", out var caProp) && caProp.ValueKind == JsonValueKind.True;

            var roles = ReadStringArray(root, "roles");
            var perms = new HashSet<string>(ReadStringArray(root, "perms"), StringComparer.OrdinalIgnoreCase);
            var stepUp = new HashSet<string>(ReadStringArray(root, "stepUp"), StringComparer.OrdinalIgnoreCase);
            var hash = root.TryGetProperty("hash", out var hashProp) && hashProp.ValueKind == JsonValueKind.String
                ? hashProp.GetString()!
                : PermissionSnapshot.ComputePermissionsHash(perms);

            snapshot = new PermissionSnapshot(isPrincipalActive, isContextActive, roles, perms, stepUp, hash);
            return true;
        }
        catch (JsonException)
        {
            snapshot = PermissionSnapshot.Deny;
            return false;
        }
    }

    private static string[] ReadStringArray(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<string>();
        }

        var list = new List<string>(arr.GetArrayLength());
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                var str = item.GetString();
                if (!string.IsNullOrWhiteSpace(str))
                {
                    list.Add(str);
                }
            }
        }

        return list.ToArray();
    }
}
