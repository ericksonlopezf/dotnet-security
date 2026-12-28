// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

using System;

/// <summary>
/// Provides canonical wire-protocol formatting and parsing extensions for <see cref="SecurityPlane"/> claims and GUC contexts.
/// </summary>
public static class SecurityPlaneWireFormat
{
    /// <summary>
    /// Converts a <see cref="SecurityPlane"/> value to its canonical uppercase wire code (<c>"CONTROL"</c>, <c>"TENANT"</c>, or <c>"M2M"</c>).
    /// </summary>
    /// <param name="plane">The security plane value to format.</param>
    /// <returns>The canonical uppercase wire representation.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="plane"/> is <see cref="SecurityPlane.None"/> or is not a supported <see cref="SecurityPlane"/> value.
    /// </exception>
    public static string ToWireCode(this SecurityPlane plane) => plane switch
    {
        SecurityPlane.Control => "CONTROL",
        SecurityPlane.Tenant => "TENANT",
        SecurityPlane.Service => "M2M",
        _ => throw new ArgumentOutOfRangeException(nameof(plane), plane, "Unsupported security plane.")
    };

    /// <summary>
    /// Attempts to parse a wire representation (<c>"CONTROL"</c>, <c>"TENANT"</c>, <c>"M2M"</c>, or <c>"SERVICE"</c>) into a <see cref="SecurityPlane"/>.
    /// </summary>
    /// <param name="raw">The raw claim or header string.</param>
    /// <param name="plane">When this method returns, contains the parsed <see cref="SecurityPlane"/> if successful.</param>
    /// <returns><see langword="true"/> if <paramref name="raw"/> matched a canonical security plane code; otherwise, <see langword="false"/>.</returns>
    public static bool TryParseWireCode(string? raw, out SecurityPlane plane)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            plane = SecurityPlane.None;
            return false;
        }

        var trimmed = raw.AsSpan().Trim();
        if (trimmed.Equals("CONTROL", StringComparison.OrdinalIgnoreCase))
        {
            plane = SecurityPlane.Control;
            return true;
        }

        if (trimmed.Equals("TENANT", StringComparison.OrdinalIgnoreCase))
        {
            plane = SecurityPlane.Tenant;
            return true;
        }

        if (trimmed.Equals("M2M", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("SERVICE", StringComparison.OrdinalIgnoreCase))
        {
            plane = SecurityPlane.Service;
            return true;
        }

        plane = SecurityPlane.None;
        return false;
    }
}
