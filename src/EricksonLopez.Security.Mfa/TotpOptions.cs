// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System;

/// <summary>
/// Specifies configuration options for TOTP code generation and verification.
/// </summary>
public sealed class TotpOptions
{
    /// <summary>
    /// Specifies the minimum permitted TOTP time-step period in seconds.
    /// </summary>
    public const int MinPeriodSeconds = 15;

    /// <summary>
    /// Specifies the maximum permitted TOTP time-step period in seconds.
    /// </summary>
    public const int MaxPeriodSeconds = 300;

    /// <summary>
    /// Specifies the maximum permitted clock-drift window in time steps.
    /// </summary>
    public const int MaxAllowedDriftSteps = 10;

    private int _digits = 6;
    private int _periodSeconds = 30;
    private int _allowedDriftSteps = 1;
    private TotpHashAlgorithm _algorithm = TotpHashAlgorithm.Sha1;

    /// <summary>
    /// Gets or sets the number of digits in the generated TOTP code.
    /// </summary>
    /// <value>Either <c>6</c> or <c>8</c>. The default value is <c>6</c>.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is neither <c>6</c> nor <c>8</c>.</exception>
    public int Digits
    {
        get => _digits;
        set
        {
            if (value is not (6 or 8))
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Digits must be either 6 or 8.");
            }

            _digits = value;
        }
    }

    /// <summary>
    /// Gets or sets the TOTP time-step period, in seconds.
    /// </summary>
    /// <value>
    /// A duration in seconds within the valid range <c>15</c> (<see cref="MinPeriodSeconds"/>) through
    /// <c>300</c> (<see cref="MaxPeriodSeconds"/>). The default value is <c>30</c>.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is outside the range <c>15</c> through <c>300</c>.</exception>
    public int PeriodSeconds
    {
        get => _periodSeconds;
        set
        {
            if (value is < MinPeriodSeconds or > MaxPeriodSeconds)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "PeriodSeconds must be between 15 and 300 seconds.");
            }

            _periodSeconds = value;
        }
    }

    /// <summary>
    /// Gets or sets the cryptographic hash algorithm used for TOTP HMAC computation.
    /// </summary>
    /// <value>A defined <see cref="TotpHashAlgorithm"/> value. The default value is <see cref="TotpHashAlgorithm.Sha1"/>.</value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is not a defined <see cref="TotpHashAlgorithm"/>.</exception>
    public TotpHashAlgorithm Algorithm
    {
        get => _algorithm;
        set
        {
            if (!Enum.IsDefined(value))
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Specified TOTP hash algorithm is not supported.");
            }

            _algorithm = value;
        }
    }

    /// <summary>
    /// Gets or sets the number of clock-drift time steps permitted before and after the current time step.
    /// </summary>
    /// <value>
    /// A non-negative step count up to <c>10</c> (<see cref="MaxAllowedDriftSteps"/>). The default value is <c>1</c>
    /// (allowing plus or minus one time step around the current step).
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is negative or greater than <c>10</c>.</exception>
    public int AllowedDriftSteps
    {
        get => _allowedDriftSteps;
        set
        {
            if (value is < 0 or > MaxAllowedDriftSteps)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "AllowedDriftSteps must be between 0 and 10.");
            }

            _allowedDriftSteps = value;
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether to prevent replay attacks by rejecting already consumed codes
    /// within their validity time-step window (RFC 6238 Section 5.2).
    /// </summary>
    /// <value><see langword="true"/> to reject replayed codes; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool PreventReplay { get; set; } = true;
}
