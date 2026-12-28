// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Models;

/// <summary>
/// Specifies the operational failure posture when the Have I Been Pwned (HIBP) range service is unreachable or returns an invalid response.
/// </summary>
public enum HibpFailurePolicy
{
    /// <summary>
    /// Rejects password validation when the HIBP service fails, times out, or returns a truncated/anomalous stream (secure default).
    /// </summary>
    FailClosed = 0,

    /// <summary>
    /// Logs a security warning and allows password validation to proceed when the external HIBP service is unavailable.
    /// </summary>
    FailOpen = 1
}
