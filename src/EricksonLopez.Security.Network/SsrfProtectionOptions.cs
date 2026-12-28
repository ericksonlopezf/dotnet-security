// Copyright © Erickson Lopez. MIT License.
using System.Collections.Generic;
using System.Net;

namespace EricksonLopez.Security.Network;

/// <summary>
/// Specifies configuration options for Server-Side Request Forgery (SSRF) prevention.
/// </summary>
public sealed class SsrfProtectionOptions
{
    /// <summary>
    /// Gets the list of default prohibited IP address ranges (RFC 1918, loopbacks, link-local, cloud metadata).
    /// </summary>
    public static readonly IReadOnlyList<IpAddressRange> DefaultBlockedRanges = new List<IpAddressRange>
    {
        // IPv4 Loopback & "This" Network (RFC 1122, RFC 6890)
        IpAddressRange.Parse("0.0.0.0/8"),
        IpAddressRange.Parse("127.0.0.0/8"),

        // IPv4 Private Networks (RFC 1918)
        IpAddressRange.Parse("10.0.0.0/8"),
        IpAddressRange.Parse("172.16.0.0/12"),
        IpAddressRange.Parse("192.168.0.0/16"),

        // IPv4 Link-Local & Cloud Metadata (RFC 3927)
        IpAddressRange.Parse("169.254.0.0/16"),

        // IPv4 Carrier-grade NAT (RFC 6598) & Benchmarking (RFC 2544)
        IpAddressRange.Parse("100.64.0.0/10"),
        IpAddressRange.Parse("198.18.0.0/15"),

        // IPv4 Documentation (RFC 5737: TEST-NET-1, TEST-NET-2, TEST-NET-3)
        IpAddressRange.Parse("192.0.2.0/24"),
        IpAddressRange.Parse("198.51.100.0/24"),
        IpAddressRange.Parse("203.0.113.0/24"),

        // IPv4 IETF Protocol Assignments (RFC 6890)
        IpAddressRange.Parse("192.0.0.0/24"),

        // IPv4 Multicast (RFC 5771) & Reserved / Class E (RFC 1112) & Broadcast (RFC 919)
        IpAddressRange.Parse("224.0.0.0/4"),
        IpAddressRange.Parse("240.0.0.0/4"),
        IpAddressRange.Parse("255.255.255.255/32"),

        // IPv6 Loopback & Unspecified (RFC 4291)
        IpAddressRange.Parse("::/128"),
        IpAddressRange.Parse("::1/128"),

        // IPv6 Unique Local (fc00::/7) & Link-Local (fe80::/10) (RFC 4193, RFC 4291)
        IpAddressRange.Parse("fc00::/7"),
        IpAddressRange.Parse("fe80::/10"),

        // IPv6 Multicast (RFC 4291 §2.7)
        IpAddressRange.Parse("ff00::/8"),

        // IPv6 Documentation (RFC 3849) & Benchmarking (RFC 5180)
        IpAddressRange.Parse("2001:db8::/32"),
        IpAddressRange.Parse("2001:2::/48"),

        // IPv6 Deprecated IPv4-Compatible prefix (RFC 4291 §2.5.5.1) & SIIT IPv4-Translated (RFC 6052)
        IpAddressRange.Parse("::/96"),
        IpAddressRange.Parse("::ffff:0:0:0/96"),

        // IPv6 Transition / Translation prefixes (NAT64 Well-Known RFC 6052, NAT64 Local-Use RFC 8215, Teredo RFC 4380, 6to4 RFC 3056)
        IpAddressRange.Parse("64:ff9b::/96"),
        IpAddressRange.Parse("64:ff9b:1::/48"),
        IpAddressRange.Parse("2001::/32"),
        IpAddressRange.Parse("2002::/16")
    }.AsReadOnly();

    /// <summary>
    /// Gets the list of prohibited IP address ranges enforced during DNS and IP validation.
    /// </summary>
    /// <value>
    /// A mutable list initialized with all entries from <see cref="DefaultBlockedRanges"/>.
    /// </value>
    public IList<IpAddressRange> BlockedRanges { get; } = new List<IpAddressRange>(DefaultBlockedRanges);

    /// <summary>
    /// Gets the list of explicitly allowed IP address ranges that override <see cref="BlockedRanges"/>.
    /// </summary>
    /// <value>A mutable list of allowed CIDR ranges. The default is an empty list.</value>
    public IList<IpAddressRange> AllowedRanges { get; } = new List<IpAddressRange>();

    /// <summary>
    /// Gets the set of allowed hostnames compared using case-insensitive ordinal semantics.
    /// </summary>
    /// <value>A mutable set of allowed hostnames (for example, <c>"api.partner.com"</c>). The default is an empty set.</value>
    public ISet<string> AllowedHostnames { get; } = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets or sets a value indicating whether requests must be strictly restricted to <see cref="AllowedHostnames"/>.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to reject unlisted hosts and direct IP literals even when <see cref="AllowedHostnames"/> is empty;
    /// <see langword="false"/> to allow arbitrary hosts unless <see cref="AllowedHostnames"/> is non-empty. The default value is <see langword="false"/>.
    /// </value>
    public bool RestrictToAllowedHostnames { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether HTTPS is required for all outgoing requests.
    /// </summary>
    /// <value><see langword="true"/> to reject cleartext HTTP requests and redirects; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool RequireHttps { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether insecure <c>http://</c> requests are permitted.
    /// </summary>
    /// <value>
    /// Convenience inverse alias for <see cref="RequireHttps"/>. Non-HTTP(S) schemes (<c>file:</c>, <c>ftp:</c>, <c>gopher:</c>, <c>ws:</c>)
    /// are always rejected. The default value is <see langword="false"/>.
    /// </value>
    public bool AllowInsecureHttp
    {
        get => !RequireHttps;
        set => RequireHttps = !value;
    }

    /// <summary>
    /// Gets an optional allowlist of permitted TCP destination ports (for example, <c>443</c> and <c>8443</c>).
    /// </summary>
    /// <value>
    /// A mutable set of permitted TCP ports. When empty (the default), any valid TCP port (<c>1</c> through <c>65535</c>) is permitted;
    /// when populated, connections and redirects to unlisted ports are rejected.
    /// </value>
    public ISet<int> AllowedPorts { get; } = new HashSet<int>();

    /// <summary>
    /// Gets or sets the maximum number of automatic HTTP redirects followed per request, with each redirect target validated against SSRF rules.
    /// </summary>
    /// <value>The maximum redirect hop count. The default value is <c>5</c>.</value>
    public int MaxRedirects { get; set; } = 5;

    /// <summary>
    /// Gets or sets a value indicating whether to block well-known cloud metadata hostnames and link-local metadata endpoints.
    /// </summary>
    /// <value><see langword="true"/> to block cloud metadata hostnames; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool BlockCloudMetadata { get; set; } = true;
}
