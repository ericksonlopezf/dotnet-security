// Copyright © Erickson Lopez. MIT License.
using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

namespace EricksonLopez.Security.Network;

/// <summary>
/// Provides DNS resolution with validation against prohibited private network ranges and cloud metadata services.
/// </summary>
public sealed class SafeDnsResolver : ISafeDnsResolver
{
    // NET-005 fix: expanded cloud metadata hostname blocklist.
    // Note: IP-based metadata services (e.g., 169.254.169.254, 100.100.100.200) are also
    // covered by CIDR ranges in SsrfProtectionOptions.DefaultBlockedRanges, but hostname-based
    // requests that resolve to non-CIDR IPs must be explicitly blocked here.
    private static readonly string[] s_cloudMetadataHosts =
    [
        // GCP
        "metadata.google.internal",

        // Tencent Cloud
        "metadata.tencentyun.com",

        // Generic/legacy internal metadata hostname
        "instance-data",

        // Universal IMDS IP (hostname form — IP form is blocked by 169.254.0.0/16 CIDR)
        "169.254.169.254",

        // AWS ECS task metadata (distinct from IMDS)
        "169.254.170.2",

        // Alibaba Cloud metadata (100.100.100.200 — blocked by 100.64.0.0/10 CGNAT CIDR)
        "100.100.100.200",

        // Azure IMDS hostname variants
        "metadata.azure.com",
        "azure-metadata.azure.com",

        // Equinix Metal (formerly Packet.net)
        "metadata.packet.net",

        // Hetzner Cloud
        "metadata.hetzner.cloud",

        // Oracle Cloud Infrastructure (169.254.169.254 — already listed above and covered by 169.254.0.0/16 CIDR)
    ];

    private readonly SsrfProtectionOptions _options;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _dnsLookup;

    /// <summary>
    /// Initializes a new instance of the <see cref="SafeDnsResolver"/> class.
    /// </summary>
    /// <param name="options">SSRF protection options.</param>
    /// <param name="dnsLookup">Optional DNS lookup delegate for testing and simulation.</param>
    public SafeDnsResolver(
        SsrfProtectionOptions? options = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsLookup = null)
    {
        _options = options ?? new SsrfProtectionOptions();
        _dnsLookup = dnsLookup ?? ((h, ct) => Dns.GetHostAddressesAsync(h, ct));
    }

    /// <inheritdoc />
    public async Task<Result<IPAddress[]>> ResolveAndValidateAsync(
        string host,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(host))
        {
            return Error.Validation("SafeDnsResolver.EmptyHost", "Target host cannot be null or whitespace.");
        }

        var normalizedHost = NormalizeHostInput(host);
        if (string.IsNullOrWhiteSpace(normalizedHost))
        {
            return Error.Validation("SafeDnsResolver.EmptyHost", "Target host cannot be null or whitespace.");
        }

        // / FINDING-WEB-01 fix: reject non-canonical numeric IPv4 formats (octal, hex, 1-part integer,
        // 2/3-part shorthand) BEFORE IPAddress.TryParse or OS getaddrinfo lookup so SSRF bypass encodings fail closed.
        if (HasAmbiguousNumericFormat(normalizedHost))
        {
            return Error.Forbidden(
                "SafeDnsResolver.AmbiguousIpFormat",
                $"Host '{normalizedHost}' uses non-canonical or ambiguous numeric IPv4 formatting.");
        }

        // 1. Cloud metadata host check
        if (_options.BlockCloudMetadata && s_cloudMetadataHosts.Contains(normalizedHost, StringComparer.OrdinalIgnoreCase))
        {
            return Error.Forbidden(
                "SafeDnsResolver.CloudMetadataBlocked",
                $"Access to cloud metadata host '{normalizedHost}' is strictly prohibited.");
        }

        // 2. Allowlisted hostnames resolution with IP address validation
        if (_options.AllowedHostnames.Contains(normalizedHost))
        {
            try
            {
                var allowedIps = await _dnsLookup(normalizedHost, cancellationToken).ConfigureAwait(false);
                if (allowedIps.Length == 0)
                {
                    return Error.Failure("SafeDnsResolver.NoAddressesResolved", $"No IP addresses resolved for allowlisted host '{normalizedHost}'.");
                }

                foreach (var ip in allowedIps)
                {
                    var validationError = ValidateAddress(ip);
                    if (validationError != null)
                    {
                        return validationError;
                    }
                }

                return Result<IPAddress[]>.Success(allowedIps);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                return Error.Failure("SafeDnsResolver.DnsResolutionFailed", $"DNS resolution failed for allowlisted host '{normalizedHost}': {ex.Message}");
            }
        }

        // NET-002 fix: activate the allowlist restriction automatically when AllowedHostnames has entries.
        var hostsAreRestricted = _options.RestrictToAllowedHostnames || _options.AllowedHostnames.Count > 0;
        if (hostsAreRestricted)
        {
            return Error.Forbidden(
                "SafeDnsResolver.HostNotAllowed",
                $"Target host '{normalizedHost}' is not present in the allowed hostnames list.");
        }

        // 3. Check if host is directly an IP literal
        if (IPAddress.TryParse(normalizedHost, out var directIp))
        {
            if (directIp.AddressFamily == AddressFamily.InterNetwork &&
                !string.Equals(directIp.ToString(), normalizedHost, StringComparison.Ordinal))
            {
                return Error.Forbidden(
                    "SafeDnsResolver.AmbiguousIpFormat",
                    $"Host '{normalizedHost}' uses non-canonical numeric IPv4 formatting.");
            }

            var validationError = ValidateAddress(directIp);
            if (validationError != null)
            {
                return validationError;
            }

            return Result<IPAddress[]>.Success([directIp]);
        }

        // 4. Resolve host to IP addresses via DNS
        IPAddress[] addresses;
        try
        {
            addresses = await _dnsLookup(normalizedHost, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException ex)
        {
            return Error.Failure(
                "SafeDnsResolver.HostNotFound",
                $"DNS resolution failed for host '{normalizedHost}': {ex.Message}");
        }
        catch (Exception ex)
        {
            return Error.Failure(
                "SafeDnsResolver.DnsResolutionFailed",
                $"DNS resolution failed for host '{normalizedHost}': {ex.Message}");
        }

        if (addresses.Length == 0)
        {
            return Error.Failure(
                "SafeDnsResolver.NoAddressesResolved",
                $"DNS resolution for host '{normalizedHost}' returned no IP addresses.");
        }

        // 5. Validate EVERY resolved IP address to prevent DNS rebinding attacks
        foreach (var address in addresses)
        {
            var error = ValidateAddress(address);
            if (error != null)
            {
                return error;
            }
        }

        return Result<IPAddress[]>.Success(addresses);
    }

    private Error? ValidateAddress(IPAddress address)
    {
        // fix: If IPv6 address embeds an IPv4 address (mapped, compatible, NAT64, 6to4, Teredo, SIIT),
        // recursively validate the embedded IPv4 address first.
        if (TryExtractEmbeddedIPv4(address, out var embeddedIPv4) && embeddedIPv4 is not null)
        {
            var embeddedError = ValidateAddress(embeddedIPv4);
            if (embeddedError is not null)
            {
                return embeddedError;
            }
        }

        // NET-006 fix: normalize IPv4-mapped IPv6 addresses (::ffff:10.0.0.1 → 10.0.0.1) before
        // range validation. IpAddressRange.Contains() already handles this mapping internally, but
        // we normalize here for consistent error messages and to simplify allowed/blocked range logic.
        var normalizedAddress = address.IsIPv4MappedToIPv6
            ? address.MapToIPv4()
            : address;

        // Allowed ranges override blocked ranges
        foreach (var allowed in _options.AllowedRanges)
        {
            if (allowed.Contains(normalizedAddress))
            {
                return null;
            }
        }

        // Check blocked ranges
        foreach (var blocked in _options.BlockedRanges)
        {
            if (blocked.Contains(normalizedAddress))
            {
                return Error.Forbidden(
                    "SafeDnsResolver.ProhibitedIpRange",
                    $"Resolved IP address '{normalizedAddress}' falls within prohibited network range.");
            }
        }

        return null;
    }

    internal static bool TryExtractEmbeddedIPv4(IPAddress address, out IPAddress? embeddedIPv4)
    {
        embeddedIPv4 = null;
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        // 1. IPv4-Mapped IPv6 (::ffff:a.b.c.d /96)
        if (address.IsIPv4MappedToIPv6)
        {
            embeddedIPv4 = address.MapToIPv4();
            return true;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out _))
        {
            return false;
        }

        // 2. IPv4-Compatible IPv6 (::a.b.c.d /96, RFC 4291 §2.5.5.1)
        // First 12 bytes are 0x00. Exclude ::/128 and ::1/128 which are standard loopback/unspecified.
        bool first12Zero = true;
        for (int i = 0; i < 12; i++)
        {
            if (bytes[i] != 0)
            {
                first12Zero = false;
                break;
            }
        }

        if (first12Zero)
        {
            // If not :: and not ::1
            if (bytes[12] != 0 || bytes[13] != 0 || bytes[14] != 0 || (bytes[15] != 0 && bytes[15] != 1))
            {
                embeddedIPv4 = new IPAddress(bytes.Slice(12, 4));
                return true;
            }
        }

        // 3. NAT64 Well-Known Prefix (64:ff9b::/96, RFC 6052)
        // Bytes 0..3: 0x00, 0x64, 0xFF, 0x9B. Bytes 4..11: 0x00.
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B)
        {
            bool middleZero = true;
            for (int i = 4; i < 12; i++)
            {
                if (bytes[i] != 0)
                {
                    middleZero = false;
                    break;
                }
            }

            if (middleZero)
            {
                embeddedIPv4 = new IPAddress(bytes.Slice(12, 4));
                return true;
            }
        }

        // 4. 6to4 Anycast / Prefix (2002::/16, RFC 3056)
        // Bytes 0..1: 0x20, 0x02. Bytes 2..5 contain embedded IPv4 address.
        if (bytes[0] == 0x20 && bytes[1] == 0x02)
        {
            embeddedIPv4 = new IPAddress(bytes.Slice(2, 4));
            return true;
        }

        // 5. Teredo (2001::/32, RFC 4380)
        // Bytes 0..3: 0x20, 0x01, 0x00, 0x00.
        // Bytes 12..15 contain client IPv4 inverted (XOR 0xFF).
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00)
        {
            Span<byte> ipv4Span = stackalloc byte[4];
            ipv4Span[0] = (byte)~bytes[12];
            ipv4Span[1] = (byte)~bytes[13];
            ipv4Span[2] = (byte)~bytes[14];
            ipv4Span[3] = (byte)~bytes[15];
            embeddedIPv4 = new IPAddress(ipv4Span);
            return true;
        }

        // 6. IPv4-Translated / SIIT (::ffff:0:a.b.c.d /96, RFC 6052 / RFC 6145)
        // Bytes 0..7: 0x00. Bytes 8..9: 0xFF, 0xFF. Bytes 10..11: 0x00.
        if (bytes[8] == 0xFF && bytes[9] == 0xFF && bytes[10] == 0x00 && bytes[11] == 0x00)
        {
            bool first8Zero = true;
            for (int i = 0; i < 8; i++)
            {
                if (bytes[i] != 0)
                {
                    first8Zero = false;
                    break;
                }
            }

            if (first8Zero)
            {
                embeddedIPv4 = new IPAddress(bytes.Slice(12, 4));
                return true;
            }
        }

        return false;
    }

    private static string NormalizeHostInput(string host)
    {
        var trimmed = host.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '[' && trimmed[^1] == ']')
        {
            trimmed = trimmed[1..^1];
        }
        else
        {
            trimmed = trimmed.TrimEnd('.');
        }

        // Normalize RFC 6874 URI percent-encoded IPv6 zone separator (%25 -> %)
        int zoneIdx = trimmed.IndexOf("%25", StringComparison.OrdinalIgnoreCase);
        if (zoneIdx > 0 && trimmed.Contains(':', StringComparison.Ordinal))
        {
            trimmed = string.Concat(trimmed.AsSpan(0, zoneIdx), "%", trimmed.AsSpan(zoneIdx + 3));
        }

        return trimmed;
    }

    internal static bool HasAmbiguousNumericFormat(string host)
    {
        if (string.IsNullOrEmpty(host) || host.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        var parts = host.Split('.');
        if (parts.Length == 0 || parts.Length > 4)
        {
            return false;
        }

        bool hasHexPart = false;
        bool hasLeadingZero = false;

        foreach (var part in parts)
        {
            if (part.Length == 0)
            {
                return false;
            }

            if (IsHexSegment(part))
            {
                hasHexPart = true;
                continue;
            }

            if (!IsAllDigits(part))
            {
                return false;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                hasLeadingZero = true;
            }
        }

        return parts.Length != 4 || hasHexPart || hasLeadingZero;
    }

    private static bool IsHexSegment(string part)
    {
        if (part.Length < 3 || part[0] != '0' || (part[1] != 'x' && part[1] != 'X'))
        {
            return false;
        }

        for (int i = 2; i < part.Length; i++)
        {
            char c = part[i];
            bool isHex = (c >= '0' && c <= '9') ||
                         (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAllDigits(string str)
    {
        foreach (char c in str)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
        }
        return true;
    }
}
