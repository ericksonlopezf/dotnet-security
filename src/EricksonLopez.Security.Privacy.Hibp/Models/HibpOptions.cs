// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Models;

using System;

/// <summary>
/// Specifies configuration options for the Have I Been Pwned (HIBP) API client and validator.
/// </summary>
public sealed class HibpOptions
{
    private string _baseUrl = "https://api.pwnedpasswords.com/";
    private TimeSpan _timeout = TimeSpan.FromSeconds(5);
    private long _maxAllowedBreachCount;
    private HibpFailurePolicy _failurePolicy = HibpFailurePolicy.FailClosed;

    /// <summary>
    /// Gets or sets the HTTPS base URL for the HIBP Pwned Passwords API.
    /// </summary>
    /// <value>
    /// An absolute HTTPS URI string. The default value is <c>"https://api.pwnedpasswords.com/"</c>.
    /// </value>
    /// <exception cref="ArgumentException"><paramref name="value"/> is <see langword="null"/>, whitespace, not an absolute URI, or does not use the <c>https://</c> scheme.</exception>
    public string BaseUrl
    {
        get => _baseUrl;
        set
        {
            ValidateHttpsBaseUrl(value, nameof(value));
            _baseUrl = value;
        }
    }

    /// <summary>
    /// Gets or sets the <c>User-Agent</c> HTTP header string required by the HIBP API policy.
    /// </summary>
    /// <value>The user-agent string sent on range requests. The default value is <c>"EricksonLopez-Security-Hibp-Client"</c>.</value>
    public string UserAgent { get; set; } = "EricksonLopez-Security-Hibp-Client";

    /// <summary>
    /// Gets or sets a value indicating whether <c>Add-Padding: true</c> is requested.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to request padded k-Anonymity responses; note that <see cref="Clients.HaveIBeenPwnedClient"/>
    /// always sends <c>Add-Padding: true</c> to prevent traffic-analysis side channels. The default value is <see langword="true"/>.
    /// </value>
    public bool AddPadding { get; set; } = true;

    /// <summary>
    /// Gets or sets the HTTP request timeout for HIBP API calls.
    /// </summary>
    /// <value>
    /// A positive duration up to <c>60</c> seconds. The default value is <c>5</c> seconds.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to zero or exceeds 60 seconds.</exception>
    public TimeSpan Timeout
    {
        get => _timeout;
        set
        {
            if (value <= TimeSpan.Zero || value > TimeSpan.FromSeconds(60))
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Timeout must be greater than zero and at most 60 seconds.");
            }

            _timeout = value;
        }
    }

    /// <summary>
    /// Gets or sets the maximum allowable breach count for password validation.
    /// </summary>
    /// <value>
    /// A non-negative threshold count (<c>0</c> requires the password to have zero observed breaches).
    /// The default value is <c>0</c>.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is negative.</exception>
    public long MaxAllowedBreachCount
    {
        get => _maxAllowedBreachCount;
        set
        {
            if (value < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "MaxAllowedBreachCount cannot be negative.");
            }

            _maxAllowedBreachCount = value;
        }
    }

    /// <summary>
    /// Gets or sets the outage failure posture for <see cref="Validators.PasswordPwnedValidator"/>.
    /// </summary>
    /// <value>
    /// A defined <see cref="HibpFailurePolicy"/> value. The default value is <see cref="HibpFailurePolicy.FailClosed"/>.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is not a defined <see cref="HibpFailurePolicy"/>.</exception>
    public HibpFailurePolicy FailurePolicy
    {
        get => _failurePolicy;
        set
        {
            if (!Enum.IsDefined(value))
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Specified HIBP failure policy is not defined.");
            }

            _failurePolicy = value;
        }
    }

    internal static Uri ValidateHttpsBaseUrl(string? baseUrl, string paramName)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            throw new ArgumentException("HIBP BaseUrl cannot be null or whitespace.", paramName);
        }

        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("HIBP BaseUrl must be an absolute HTTPS URI ('https://').", paramName);
        }

        var normalized = baseUrl.EndsWith('/') ? baseUrl : baseUrl + "/";
        return new Uri(normalized, UriKind.Absolute);
    }
}
