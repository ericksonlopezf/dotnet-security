// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Approvals;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;

/// <summary>
/// Provides the default HMAC-SHA256 implementation of <see cref="IMakerCheckerGrantValidator"/> enforcing strict dual-control separation of duties,
/// unambiguous length-prefixed binary HMAC framing, resource and payload digest binding, single-use replay prevention,
/// and RFC 4648 §3.5 canonical Base64Url MAC verification.
/// </summary>
public sealed class MakerCheckerGrantValidator : IMakerCheckerGrantValidator, IDisposable
{
    /// <summary>
    /// Specifies the maximum encoded grant token character length accepted before pre-decode rejection.
    /// </summary>
    public const int MaxTokenLengthChars = 2048;

    private const int MaxFieldLengthChars = 256;
    private const string TokenPrefix = "mcg2";
    private const string WildcardUnboundSentinel = "*";
    private const byte BinaryFormatVersion = 2;

    private static ReadOnlySpan<byte> MacDomainHeader => "EL.MCG.V2"u8;
    private static readonly TimeSpan DefaultTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxAllowedTtl = TimeSpan.FromMinutes(30);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly byte[] _signingKey;
    private readonly TimeProvider _timeProvider;
    private readonly IMakerCheckerReplayStore _replayStore;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="MakerCheckerGrantValidator"/> class with a 256-bit+ signing key.
    /// </summary>
    /// <param name="signingKey">The secret HMAC-SHA256 signing key (at least 32 bytes).</param>
    /// <param name="timeProvider">Optional time provider.</param>
    /// <param name="replayStore">Optional single-use replay prevention store (defaults to <see cref="InMemoryMakerCheckerReplayStore"/>).</param>
    /// <exception cref="ArgumentException"><paramref name="signingKey"/> is shorter than 32 bytes.</exception>
    public MakerCheckerGrantValidator(
        ReadOnlySpan<byte> signingKey,
        TimeProvider? timeProvider = null,
        IMakerCheckerReplayStore? replayStore = null)
    {
        if (signingKey.Length < 32)
        {
            throw new ArgumentException("Maker-Checker signing key must be at least 32 bytes (256 bits).", nameof(signingKey));
        }

        _signingKey = signingKey.ToArray();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayStore = replayStore ?? new InMemoryMakerCheckerReplayStore(timeProvider: _timeProvider);
    }

    /// <inheritdoc />
    public Result<string> IssueGrant(
        Guid approverId,
        Guid actorId,
        Guid companyId,
        string scope,
        TimeSpan? ttl = null)
    {
        var guidCheck = ValidateGuidPrincipals(approverId, actorId, companyId);
        if (guidCheck.IsFailure)
        {
            return Result<string>.Failure(guidCheck.Error);
        }

        return IssueCore(
            companyId: companyId,
            approverGuid: approverId,
            actorGuid: actorId,
            makerId: actorId.ToString("N"),
            checkerId: approverId.ToString("N"),
            scope: scope,
            targetResourceId: WildcardUnboundSentinel,
            payloadSha256Hex: WildcardUnboundSentinel,
            isResourceBound: false,
            ttl: ttl);
    }

    /// <inheritdoc />
    public Result<string> IssueGrant(
        Guid approverId,
        Guid actorId,
        Guid companyId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        TimeSpan? ttl = null)
    {
        var guidCheck = ValidateGuidPrincipals(approverId, actorId, companyId);
        if (guidCheck.IsFailure)
        {
            return Result<string>.Failure(guidCheck.Error);
        }

        return IssueCore(
            companyId: companyId,
            approverGuid: approverId,
            actorGuid: actorId,
            makerId: actorId.ToString("N"),
            checkerId: approverId.ToString("N"),
            scope: scope,
            targetResourceId: targetResourceId,
            payloadSha256Hex: payloadSha256Hex,
            isResourceBound: true,
            ttl: ttl);
    }

    /// <inheritdoc />
    public Result<string> IssueGrant(
        string makerId,
        string checkerId,
        string scope,
        TimeSpan? ttl = null) =>
        IssueCore(
            companyId: Guid.Empty,
            approverGuid: Guid.Empty,
            actorGuid: Guid.Empty,
            makerId: makerId,
            checkerId: checkerId,
            scope: scope,
            targetResourceId: WildcardUnboundSentinel,
            payloadSha256Hex: WildcardUnboundSentinel,
            isResourceBound: false,
            ttl: ttl);

    /// <inheritdoc />
    public Result<string> IssueGrant(
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        TimeSpan? ttl = null) =>
        IssueCore(
            companyId: Guid.Empty,
            approverGuid: Guid.Empty,
            actorGuid: Guid.Empty,
            makerId: makerId,
            checkerId: checkerId,
            scope: scope,
            targetResourceId: targetResourceId,
            payloadSha256Hex: payloadSha256Hex,
            isResourceBound: true,
            ttl: ttl);

    /// <inheritdoc />
    public Result<VerifiedApprovalGrant> Validate(
        ReadOnlySpan<char> token,
        Guid actorId,
        Guid companyId,
        string requiredScope)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (actorId == Guid.Empty || companyId == Guid.Empty || !IsValidFieldToken(requiredScope))
        {
            return Error.Validation("MakerChecker.InvalidContext", "ActorId, CompanyId, and a valid RequiredScope are mandatory.");
        }

        return ValidateSyncCore(
            token: token,
            expectedCompanyId: companyId,
            requireCompanyMatch: true,
            expectedActorGuid: actorId,
            expectedMakerId: actorId.ToString("N"),
            requiredScope: requiredScope,
            expectedTargetResourceId: null,
            expectedPayloadSha256Hex: null,
            requireResourceBinding: false);
    }

    /// <inheritdoc />
    public Result<VerifiedApprovalGrant> Validate(
        ReadOnlySpan<char> token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (actorId == Guid.Empty ||
            companyId == Guid.Empty ||
            !IsValidFieldToken(requiredScope) ||
            !IsValidBoundResource(expectedTargetResourceId) ||
            !IsValidPayloadDigest(expectedPayloadSha256Hex))
        {
            return Error.Validation("MakerChecker.InvalidContext", "ActorId, CompanyId, RequiredScope, TargetResourceId, and PayloadSha256Hex are mandatory.");
        }

        return ValidateSyncCore(
            token: token,
            expectedCompanyId: companyId,
            requireCompanyMatch: true,
            expectedActorGuid: actorId,
            expectedMakerId: actorId.ToString("N"),
            requiredScope: requiredScope,
            expectedTargetResourceId: expectedTargetResourceId.Trim(),
            expectedPayloadSha256Hex: expectedPayloadSha256Hex.Trim().ToLowerInvariant(),
            requireResourceBinding: true);
    }

    /// <inheritdoc />
    public ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(token))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token cannot be null or empty.")));
        }

        if (actorId == Guid.Empty || companyId == Guid.Empty || !IsValidFieldToken(requiredScope))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Validation("MakerChecker.InvalidContext", "ActorId, CompanyId, and a valid RequiredScope are mandatory.")));
        }

        return ValidateAsyncCore(
            token: token,
            expectedCompanyId: companyId,
            requireCompanyMatch: true,
            expectedActorGuid: actorId,
            expectedMakerId: actorId.ToString("N"),
            requiredScope: requiredScope,
            expectedTargetResourceId: null,
            expectedPayloadSha256Hex: null,
            requireResourceBinding: false,
            ct: ct);
    }

    /// <inheritdoc />
    public ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(token))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token cannot be null or empty.")));
        }

        if (actorId == Guid.Empty ||
            companyId == Guid.Empty ||
            !IsValidFieldToken(requiredScope) ||
            !IsValidBoundResource(expectedTargetResourceId) ||
            !IsValidPayloadDigest(expectedPayloadSha256Hex))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Validation("MakerChecker.InvalidContext", "ActorId, CompanyId, RequiredScope, TargetResourceId, and PayloadSha256Hex are mandatory.")));
        }

        return ValidateAsyncCore(
            token: token,
            expectedCompanyId: companyId,
            requireCompanyMatch: true,
            expectedActorGuid: actorId,
            expectedMakerId: actorId.ToString("N"),
            requiredScope: requiredScope,
            expectedTargetResourceId: expectedTargetResourceId.Trim(),
            expectedPayloadSha256Hex: expectedPayloadSha256Hex.Trim().ToLowerInvariant(),
            requireResourceBinding: true,
            ct: ct);
    }

    /// <inheritdoc />
    public ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        string expectedMakerId,
        string expectedScope,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(token))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token cannot be null or empty.")));
        }

        if (!IsValidFieldToken(expectedMakerId) || !IsValidFieldToken(expectedScope))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Validation("MakerChecker.InvalidContext", "ExpectedMakerId and ExpectedScope are mandatory and must not contain '|' or control characters.")));
        }

        return ValidateAsyncCore(
            token: token,
            expectedCompanyId: Guid.Empty,
            requireCompanyMatch: false,
            expectedActorGuid: Guid.Empty,
            expectedMakerId: expectedMakerId.Trim(),
            requiredScope: expectedScope,
            expectedTargetResourceId: null,
            expectedPayloadSha256Hex: null,
            requireResourceBinding: false,
            ct: ct);
    }

    /// <inheritdoc />
    public ValueTask<Result<VerifiedApprovalGrant>> ValidateGrantAsync(
        string token,
        string expectedMakerId,
        string expectedScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(token))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token cannot be null or empty.")));
        }

        if (!IsValidFieldToken(expectedMakerId) ||
            !IsValidFieldToken(expectedScope) ||
            !IsValidBoundResource(expectedTargetResourceId) ||
            !IsValidPayloadDigest(expectedPayloadSha256Hex))
        {
            return ValueTask.FromResult(
                Result<VerifiedApprovalGrant>.Failure(
                    Error.Validation("MakerChecker.InvalidContext", "MakerId, Scope, TargetResourceId, and PayloadSha256Hex are mandatory and must not contain '|' or control characters.")));
        }

        return ValidateAsyncCore(
            token: token,
            expectedCompanyId: Guid.Empty,
            requireCompanyMatch: false,
            expectedActorGuid: Guid.Empty,
            expectedMakerId: expectedMakerId.Trim(),
            requiredScope: expectedScope,
            expectedTargetResourceId: expectedTargetResourceId.Trim(),
            expectedPayloadSha256Hex: expectedPayloadSha256Hex.Trim().ToLowerInvariant(),
            requireResourceBinding: true,
            ct: ct);
    }

    /// <summary>
    /// Zeroes the in-memory HMAC signing key buffer and marks this validator instance as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent calls to issue or validate grants
    /// throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_signingKey);
    }

    private static Result ValidateGuidPrincipals(Guid approverId, Guid actorId, Guid companyId)
    {
        if (approverId == Guid.Empty)
        {
            return Error.Validation("MakerChecker.InvalidApprover", "Approver identifier cannot be empty.");
        }

        if (actorId == Guid.Empty)
        {
            return Error.Validation("MakerChecker.InvalidActor", "Actor identifier cannot be empty.");
        }

        if (ConstantTimeGuidEquals(approverId, actorId))
        {
            return Error.Forbidden("MakerChecker.SelfApprovalForbidden", "Maker-Checker violation: an operator cannot approve their own action.");
        }

        if (companyId == Guid.Empty)
        {
            return Error.Validation("MakerChecker.InvalidCompany", "Company identifier cannot be empty.");
        }

        return Result.Success();
    }

    private Result<string> IssueCore(
        Guid companyId,
        Guid approverGuid,
        Guid actorGuid,
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        bool isResourceBound,
        TimeSpan? ttl)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!IsValidFieldToken(makerId))
        {
            return Error.Validation("MakerChecker.InvalidActor", "Maker identifier cannot be empty or contain '|' or control characters.");
        }

        if (!IsValidFieldToken(checkerId))
        {
            return Error.Validation("MakerChecker.InvalidApprover", "Checker identifier cannot be empty or contain '|' or control characters.");
        }

        string cleanMaker = makerId.Trim();
        string cleanChecker = checkerId.Trim();
        if (ConstantTimeComparer.Shared.FixedTimeEquals(cleanMaker.AsSpan(), cleanChecker.AsSpan()) ||
            string.Equals(cleanMaker, cleanChecker, StringComparison.OrdinalIgnoreCase))
        {
            return Error.Forbidden("MakerChecker.SelfApprovalForbidden", "Maker-Checker violation: an operator cannot approve their own action.");
        }

        if (!IsValidFieldToken(scope))
        {
            return Error.Validation("MakerChecker.InvalidScope", "Operation scope cannot be empty or contain '|' or control characters.");
        }

        string cleanTarget;
        string cleanDigest;
        if (isResourceBound)
        {
            if (!IsValidBoundResource(targetResourceId))
            {
                return Error.Validation("MakerChecker.InvalidTargetResource", "Target resource identifier cannot be empty, '*', or contain '|' or control characters.");
            }

            if (!IsValidPayloadDigest(payloadSha256Hex))
            {
                return Error.Validation("MakerChecker.InvalidPayloadHash", "Payload SHA-256 hex digest is invalid.");
            }

            cleanTarget = targetResourceId.Trim();
            cleanDigest = payloadSha256Hex.Trim().ToLowerInvariant();
        }
        else
        {
            cleanTarget = WildcardUnboundSentinel;
            cleanDigest = WildcardUnboundSentinel;
        }

        var effectiveTtl = ttl ?? DefaultTtl;
        if (effectiveTtl <= TimeSpan.Zero || effectiveTtl > MaxAllowedTtl)
        {
            return Error.Validation("MakerChecker.InvalidTtl", "Grant TTL must be positive and at most 30 minutes.");
        }

        var now = _timeProvider.GetUtcNow();
        long issuedUnix = now.ToUnixTimeSeconds();
        long expiresUnix = now.Add(effectiveTtl).ToUnixTimeSeconds();
        Guid grantId = CreateSortableGuid(now);
        string normalizedScope = scope.Trim().ToLowerInvariant();

        byte[] payloadBytes = SerializeBinaryPayload(
            grantId,
            companyId,
            approverGuid,
            actorGuid,
            issuedUnix,
            expiresUnix,
            isResourceBound,
            cleanMaker,
            cleanChecker,
            normalizedScope,
            cleanTarget,
            cleanDigest);

        string payloadB64 = CanonicalBase64Url.Encode(payloadBytes);

        Span<byte> mac = stackalloc byte[32];
        try
        {
            ComputeLengthPrefixedMac(payloadBytes, mac);
            string macB64 = CanonicalBase64Url.Encode(mac);
            return Result<string>.Success($"{TokenPrefix}.{payloadB64}.{macB64}");
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
        // Stryker restore all
    }

    private Result<VerifiedApprovalGrant> ValidateSyncCore(
        ReadOnlySpan<char> token,
        Guid expectedCompanyId,
        bool requireCompanyMatch,
        Guid expectedActorGuid,
        string expectedMakerId,
        string requiredScope,
        string? expectedTargetResourceId,
        string? expectedPayloadSha256Hex,
        bool requireResourceBinding)
    {
        var preResult = ValidatePreReplay(
            token,
            expectedCompanyId,
            requireCompanyMatch,
            expectedActorGuid,
            expectedMakerId,
            requiredScope,
            expectedTargetResourceId,
            expectedPayloadSha256Hex,
            requireResourceBinding,
            out string canonicalGrantKey);

        if (preResult.IsFailure)
        {
            return preResult;
        }

        var grant = preResult.Value;
        if (!_replayStore.TryConsumeGrant(canonicalGrantKey, grant.ExpiresAtUtc))
        {
            return Error.Forbidden("MakerChecker.GrantReplayed", "Approval grant has already been consumed and cannot be replayed.");
        }

        return preResult;
    }

    private async ValueTask<Result<VerifiedApprovalGrant>> ValidateAsyncCore(
        string token,
        Guid expectedCompanyId,
        bool requireCompanyMatch,
        Guid expectedActorGuid,
        string expectedMakerId,
        string requiredScope,
        string? expectedTargetResourceId,
        string? expectedPayloadSha256Hex,
        bool requireResourceBinding,
        CancellationToken ct)
    {
        var preResult = ValidatePreReplay(
            token.AsSpan(),
            expectedCompanyId,
            requireCompanyMatch,
            expectedActorGuid,
            expectedMakerId,
            requiredScope,
            expectedTargetResourceId,
            expectedPayloadSha256Hex,
            requireResourceBinding,
            out string canonicalGrantKey);

        if (preResult.IsFailure)
        {
            return preResult;
        }

        var grant = preResult.Value;
        bool consumed = await _replayStore.TryConsumeGrantAsync(canonicalGrantKey, grant.ExpiresAtUtc, ct).ConfigureAwait(false);
        if (!consumed)
        {
            return Error.Forbidden("MakerChecker.GrantReplayed", "Approval grant has already been consumed and cannot be replayed.");
        }

        return preResult;
    }

    private Result<VerifiedApprovalGrant> ValidatePreReplay(
        ReadOnlySpan<char> token,
        Guid expectedCompanyId,
        bool requireCompanyMatch,
        Guid expectedActorGuid,
        string expectedMakerId,
        string requiredScope,
        string? expectedTargetResourceId,
        string? expectedPayloadSha256Hex,
        bool requireResourceBinding,
        out string canonicalGrantKey)
    {
        canonicalGrantKey = string.Empty;

        if (token.IsEmpty || token.Length > MaxTokenLengthChars)
        {
            return Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token is empty or exceeds maximum length.");
        }

        var trimmed = token.Trim();
        if (trimmed.IsEmpty)
        {
            return Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant token is empty.");
        }

        int firstDot = trimmed.IndexOf('.');
        int lastDot = trimmed.LastIndexOf('.');
        if (firstDot <= 0 || lastDot <= firstDot + 1 || lastDot == trimmed.Length - 1)
        {
            return Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant must be a dot-delimited signed token.");
        }

        var middleCheck = trimmed.Slice(firstDot + 1, lastDot - firstDot - 1);
        if (middleCheck.IndexOf('.') >= 0)
        {
            return Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker approval grant must contain exactly three segments.");
        }

        var prefix = trimmed[..firstDot];
        if (!prefix.SequenceEqual(TokenPrefix.AsSpan()))
        {
            return Error.Unauthorized("MakerChecker.UnsupportedVersion", "Unsupported Maker-Checker token version.");
        }

        var payloadB64Span = middleCheck;
        var macB64Span = trimmed[(lastDot + 1)..];

        byte[] providedMac;
        byte[] payloadBytes;
        try
        {
            providedMac = CanonicalBase64Url.DecodeStrict(macB64Span);
            payloadBytes = CanonicalBase64Url.DecodeStrict(payloadB64Span);
        }
        catch (FormatException)
        {
            return Error.Unauthorized("MakerChecker.MalformedToken", "Maker-Checker token contains non-canonical Base64Url segments.");
        }

        if (providedMac.Length != 32)
        {
            return Error.Unauthorized("MakerChecker.InvalidSignature", "Maker-Checker signature length is invalid.");
        }

        bool macMatches;
        byte[] expectedMac = new byte[32];
        try
        {
            ComputeLengthPrefixedMac(payloadBytes, expectedMac);
            macMatches = CryptographicOperations.FixedTimeEquals(expectedMac, providedMac);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(expectedMac);
        }
        // Stryker restore all

        if (!macMatches)
        {
            return Error.Unauthorized("MakerChecker.InvalidSignature", "Maker-Checker signature verification failed.");
        }

        if (!TryDeserializeBinaryPayload(payloadBytes, out ParsedPayload parsed))
        {
            return Error.Unauthorized("MakerChecker.MalformedPayload", "Maker-Checker token payload is malformed.");
        }

        if (ConstantTimeComparer.Shared.FixedTimeEquals(parsed.CheckerId.AsSpan(), parsed.MakerId.AsSpan()) ||
            string.Equals(parsed.CheckerId, parsed.MakerId, StringComparison.OrdinalIgnoreCase) ||
            ConstantTimeComparer.Shared.FixedTimeEquals(parsed.CheckerId.AsSpan(), expectedMakerId.AsSpan()) ||
            string.Equals(parsed.CheckerId, expectedMakerId, StringComparison.OrdinalIgnoreCase) ||
            (parsed.ApproverGuid != Guid.Empty && ConstantTimeGuidEquals(parsed.ApproverGuid, expectedActorGuid)))
        {
            return Error.Forbidden("MakerChecker.SelfApprovalForbidden", "Self-approval is strictly forbidden.");
        }

        if (expectedActorGuid != Guid.Empty && parsed.ActorGuid != Guid.Empty)
        {
            if (!ConstantTimeGuidEquals(parsed.ActorGuid, expectedActorGuid))
            {
                return Error.Forbidden("MakerChecker.ActorMismatch", "Approval grant is bound to a different operator.");
            }
        }

        if (!ConstantTimeComparer.Shared.FixedTimeEquals(parsed.MakerId.AsSpan(), expectedMakerId.AsSpan()))
        {
            return Error.Forbidden("MakerChecker.ActorMismatch", "Approval grant is bound to a different operator.");
        }

        if (requireCompanyMatch)
        {
            if (parsed.CompanyId == Guid.Empty || !ConstantTimeGuidEquals(parsed.CompanyId, expectedCompanyId))
            {
                return Error.Forbidden("MakerChecker.CompanyMismatch", "Approval grant belongs to a different company.");
            }
        }
        else if (parsed.CompanyId != Guid.Empty)
        {
            return Error.Forbidden("MakerChecker.CompanyMismatch", "Company-scoped approval grant requires explicit company verification.");
        }

        string normalizedExpectedScope = requiredScope.Trim().ToLowerInvariant();
        if (!ConstantTimeComparer.Shared.FixedTimeEquals(parsed.Scope.AsSpan(), normalizedExpectedScope.AsSpan()))
        {
            return Error.Forbidden("MakerChecker.ScopeMismatch", $"Approval grant scope '{parsed.Scope}' does not authorize '{normalizedExpectedScope}'.");
        }

        if (requireResourceBinding)
        {
            if (!parsed.IsResourceBound)
            {
                return Error.Forbidden("MakerChecker.ResourceBindingRequired", "Unbound approval grant cannot authorize a resource-bound operation.");
            }

            if (!ConstantTimeComparer.Shared.FixedTimeEquals(parsed.TargetResourceId.AsSpan(), expectedTargetResourceId.AsSpan()))
            {
                return Error.Forbidden("MakerChecker.ResourceMismatch", "Approval grant is bound to a different target resource.");
            }

            if (!ConstantTimeComparer.Shared.FixedTimeEquals(parsed.PayloadSha256Hex.AsSpan(), expectedPayloadSha256Hex.AsSpan()))
            {
                return Error.Forbidden("MakerChecker.PayloadMismatch", "Approval grant payload SHA-256 digest does not match the executing request.");
            }
        }
        else if (parsed.IsResourceBound)
        {
            return Error.Forbidden("MakerChecker.ResourceBindingRequired", "Resource-bound approval grant must be validated with expected resource and payload parameters.");
        }

        long nowUnix = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (nowUnix > parsed.ExpiresUnix || parsed.ExpiresUnix < parsed.IssuedUnix)
        {
            return Error.Forbidden("MakerChecker.GrantExpired", "Approval grant has expired.");
        }

        DateTimeOffset issuedAtUtc;
        DateTimeOffset expiresAtUtc;
        try
        {
            issuedAtUtc = DateTimeOffset.FromUnixTimeSeconds(parsed.IssuedUnix);
            expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(parsed.ExpiresUnix);
        }
        catch (ArgumentOutOfRangeException)
        {
            return Error.Unauthorized("MakerChecker.MalformedPayload", "Maker-Checker timestamps are out of range.");
        }

        canonicalGrantKey = parsed.GrantId.ToString("N");

        return Result<VerifiedApprovalGrant>.Success(new VerifiedApprovalGrant(
            parsed.GrantId,
            parsed.CompanyId,
            parsed.ApproverGuid,
            parsed.ActorGuid,
            parsed.Scope,
            issuedAtUtc,
            expiresAtUtc)
        {
            MakerId = parsed.MakerId,
            CheckerId = parsed.CheckerId,
            TargetResourceId = parsed.TargetResourceId,
            PayloadSha256Hex = parsed.PayloadSha256Hex
        });
    }

    private void ComputeLengthPrefixedMac(ReadOnlySpan<byte> payloadBytes, Span<byte> destination32)
    {
        int framedLen = MacDomainHeader.Length + 4 + payloadBytes.Length;
        byte[] framed = new byte[framedLen];
        try
        {
            MacDomainHeader.CopyTo(framed);
            BinaryPrimitives.WriteInt32LittleEndian(framed.AsSpan(MacDomainHeader.Length, 4), payloadBytes.Length);
            payloadBytes.CopyTo(framed.AsSpan(MacDomainHeader.Length + 4));
            HMACSHA256.HashData(_signingKey, framed, destination32);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(framed);
        }
        // Stryker restore all
    }

    private static byte[] SerializeBinaryPayload(
        Guid grantId,
        Guid companyId,
        Guid approverGuid,
        Guid actorGuid,
        long issuedUnix,
        long expiresUnix,
        bool isResourceBound,
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex)
    {
        byte[] makerBytes = StrictUtf8.GetBytes(makerId);
        byte[] checkerBytes = StrictUtf8.GetBytes(checkerId);
        byte[] scopeBytes = StrictUtf8.GetBytes(scope);
        byte[] targetBytes = StrictUtf8.GetBytes(targetResourceId);
        byte[] digestBytes = StrictUtf8.GetBytes(payloadSha256Hex);

        // Fixed header: 1 (ver) + 16*4 (guids) + 8*2 (timestamps) + 1 (bound flag) = 82 bytes
        // Plus 5 length-prefixed UTF-8 strings: 5 * 4 + sum(lengths)
        int totalLen = 82 + 20 + makerBytes.Length + checkerBytes.Length + scopeBytes.Length + targetBytes.Length + digestBytes.Length;
        byte[] buffer = new byte[totalLen];
        Span<byte> span = buffer;

        int offset = 0;
        span[offset++] = BinaryFormatVersion;
        grantId.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        companyId.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        approverGuid.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        actorGuid.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(offset, 8), issuedUnix);
        offset += 8;
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(offset, 8), expiresUnix);
        offset += 8;
        span[offset++] = isResourceBound ? (byte)1 : (byte)0;

        WriteLengthPrefixedBytes(span, ref offset, makerBytes);
        WriteLengthPrefixedBytes(span, ref offset, checkerBytes);
        WriteLengthPrefixedBytes(span, ref offset, scopeBytes);
        WriteLengthPrefixedBytes(span, ref offset, targetBytes);
        WriteLengthPrefixedBytes(span, ref offset, digestBytes);

        return buffer;
    }

    private static void WriteLengthPrefixedBytes(Span<byte> destination, ref int offset, ReadOnlySpan<byte> segment)
    {
        BinaryPrimitives.WriteInt32LittleEndian(destination.Slice(offset, 4), segment.Length);
        offset += 4;
        segment.CopyTo(destination.Slice(offset, segment.Length));
        offset += segment.Length;
    }

    private static bool TryDeserializeBinaryPayload(ReadOnlySpan<byte> payload, out ParsedPayload parsed)
    {
        parsed = default;
        if (payload.Length < 102 || payload[0] != BinaryFormatVersion)
        {
            return false;
        }

        int offset = 1;
        Guid grantId = new(payload.Slice(offset, 16));
        offset += 16;
        Guid companyId = new(payload.Slice(offset, 16));
        offset += 16;
        Guid approverGuid = new(payload.Slice(offset, 16));
        offset += 16;
        Guid actorGuid = new(payload.Slice(offset, 16));
        offset += 16;
        long issuedUnix = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(offset, 8));
        offset += 8;
        long expiresUnix = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(offset, 8));
        offset += 8;

        byte boundByte = payload[offset++];
        if (boundByte > 1 || grantId == Guid.Empty)
        {
            return false;
        }

        bool isResourceBound = boundByte == 1;

        if (!TryReadLengthPrefixedString(payload, ref offset, out string makerId) ||
            !TryReadLengthPrefixedString(payload, ref offset, out string checkerId) ||
            !TryReadLengthPrefixedString(payload, ref offset, out string scope) ||
            !TryReadLengthPrefixedString(payload, ref offset, out string targetResourceId) ||
            !TryReadLengthPrefixedString(payload, ref offset, out string payloadSha256Hex) ||
            offset != payload.Length)
        {
            return false;
        }

        if (!IsValidFieldToken(makerId) || !IsValidFieldToken(checkerId) || !IsValidFieldToken(scope))
        {
            return false;
        }

        if (isResourceBound)
        {
            if (!IsValidBoundResource(targetResourceId) || !IsValidPayloadDigest(payloadSha256Hex))
            {
                return false;
            }
        }
        else if (targetResourceId != WildcardUnboundSentinel || payloadSha256Hex != WildcardUnboundSentinel)
        {
            return false;
        }

        parsed = new ParsedPayload(
            grantId,
            companyId,
            approverGuid,
            actorGuid,
            issuedUnix,
            expiresUnix,
            isResourceBound,
            makerId,
            checkerId,
            scope,
            targetResourceId,
            payloadSha256Hex);
        return true;
    }

    private static bool TryReadLengthPrefixedString(ReadOnlySpan<byte> source, ref int offset, out string value)
    {
        value = string.Empty;
        if (offset + 4 > source.Length)
        {
            return false;
        }

        int byteLen = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(offset, 4));
        offset += 4;
        if (byteLen <= 0 || byteLen > MaxFieldLengthChars * 4 || offset + byteLen > source.Length)
        {
            return false;
        }

        try
        {
            value = StrictUtf8.GetString(source.Slice(offset, byteLen));
            offset += byteLen;
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    private static bool IsValidFieldToken(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();
        if (trimmed.IsEmpty || trimmed.Length > MaxFieldLengthChars)
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c == '|' || c < 0x20 || c == 0x7F || char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidBoundResource(string? targetResourceId) =>
        IsValidFieldToken(targetResourceId) &&
        !string.Equals(targetResourceId!.Trim(), WildcardUnboundSentinel, StringComparison.Ordinal);

    private static bool IsValidPayloadDigest(string? payloadSha256Hex)
    {
        if (!IsValidFieldToken(payloadSha256Hex))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = payloadSha256Hex.AsSpan().Trim();
        if (trimmed.Length != 64)
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            bool isHex = (c is >= '0' and <= '9') || (c is >= 'a' and <= 'f') || (c is >= 'A' and <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    private static bool ConstantTimeGuidEquals(Guid left, Guid right)
    {
        Span<byte> a = stackalloc byte[16];
        Span<byte> b = stackalloc byte[16];
        left.TryWriteBytes(a);
        right.TryWriteBytes(b);
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static Guid CreateSortableGuid(DateTimeOffset timestamp) =>
        Guid.CreateVersion7(timestamp);

    private readonly record struct ParsedPayload(
        Guid GrantId,
        Guid CompanyId,
        Guid ApproverGuid,
        Guid ActorGuid,
        long IssuedUnix,
        long ExpiresUnix,
        bool IsResourceBound,
        string MakerId,
        string CheckerId,
        string Scope,
        string TargetResourceId,
        string PayloadSha256Hex);
}
