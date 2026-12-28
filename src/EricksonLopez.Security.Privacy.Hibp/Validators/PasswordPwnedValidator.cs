// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Validators;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Privacy.Hibp.Abstractions;
using EricksonLopez.Security.Privacy.Hibp.Clients;
using EricksonLopez.Security.Privacy.Hibp.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Result = global::EricksonLopez.Result.Result;

/// <summary>
/// Validates that passwords have not appeared in known public data breaches.
/// </summary>
public sealed class PasswordPwnedValidator : IPasswordPwnedValidator
{
    private readonly IHaveIBeenPwnedClient _client;
    private readonly HibpOptions _options;
    private readonly ILogger<PasswordPwnedValidator> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="PasswordPwnedValidator"/> class.
    /// </summary>
    /// <param name="client">The Have I Been Pwned API client for performing range queries.</param>
    /// <param name="options">The configured HIBP integration options accessor.</param>
    /// <param name="logger">Optional logger instance for diagnostic events.</param>
    /// <exception cref="ArgumentNullException"><paramref name="client"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public PasswordPwnedValidator(
        IHaveIBeenPwnedClient client,
        IOptions<HibpOptions> options,
        ILogger<PasswordPwnedValidator>? logger = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? NullLogger<PasswordPwnedValidator>.Instance;
    }

    /// <inheritdoc />
    public async Task<Result> ValidateNotPwnedAsync(string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password))
        {
            return Result.Success();
        }

        if (password.Length > HaveIBeenPwnedClient.MaxPasswordLength)
        {
            return Result.Failure(
                SecurityError.PayloadTooLarge($"Password length exceeds the maximum allowed limit of {HaveIBeenPwnedClient.MaxPasswordLength} characters."));
        }

        var checkResult = await _client.CheckPasswordAsync(password, cancellationToken).ConfigureAwait(false);
        if (checkResult.IsFailure)
        {
            if (_options.FailurePolicy == HibpFailurePolicy.FailOpen)
            {
                _logger.LogWarning(
                    "HIBP password check failed ({ErrorCode}: {Error}), but FailurePolicy is FailOpen; allowing password validation to proceed.",
                    checkResult.Error.Code,
                    checkResult.Error.Description);
                return Result.Success();
            }

            _logger.LogWarning("HIBP password validation failed to query external service: {Error}", checkResult.Error.Description);
            return Result.Failure(checkResult.Error);
        }

        var outcome = checkResult.Value;
        if (outcome.BreachCount > _options.MaxAllowedBreachCount)
        {
            _logger.LogWarning("Password compromise detected: password appeared in {Count} known data breaches.", outcome.BreachCount);
            return Result.Failure(
                SecurityError.SecurityPolicyViolation(
                    "Password.Breached",
                    $"The chosen password was found in {outcome.BreachCount:N0} publicly known data breaches and cannot be used."));
        }

        return Result.Success();
    }
}
