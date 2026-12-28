// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Secrets;

using System;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines contracts for compact versioned AES-256-GCM secret protection (<c>v1.&lt;base64url&gt;</c> and binary envelopes)
/// with external <see cref="AuthenticatedContext"/> / span / string AAD binding and HKDF key-version subkey isolation.
/// </summary>
/// <remarks>
/// Implementations omit AAD from persisted envelopes so callers must reconstruct the exact owning
/// context (<c>tenantId</c>, <c>companyId</c>, <c>userId</c>, <c>purpose</c>) at decryption time, defeating database row-swap
/// and cross-tenant confused-deputy attacks.
/// </remarks>
public interface IVersionedSecretProtector
{
    /// <summary>
    /// Gets the currently active master key version used for new encryption operations.
    /// </summary>
    int ActiveKeyVersion { get; }

    /// <summary>
    /// Gets a value indicating whether non-empty associated data (AAD) is mandatory for all protect and unprotect operations.
    /// </summary>
    bool RequireAssociatedData { get; }

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a versioned <c>v1.&lt;base64url&gt;</c> envelope bound to external AAD.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        AuthenticatedContext associatedData);

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a versioned <c>v1.&lt;base64url&gt;</c> envelope bound to raw AAD bytes.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData);

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a versioned <c>v1.&lt;base64url&gt;</c> envelope bound to a UTF-8 AAD context string.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        string? associatedDataContext);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext secret string into a versioned <c>v1.&lt;base64url&gt;</c> envelope,
    /// scrubbing intermediate UTF-8 plaintext bytes from memory before returning.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        AuthenticatedContext associatedData);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext secret string into a versioned <c>v1.&lt;base64url&gt;</c> envelope bound to raw AAD bytes.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext secret string into a versioned <c>v1.&lt;base64url&gt;</c> envelope bound to a UTF-8 AAD context string.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the <see cref="VersionedSecretEnvelope"/> on success.</returns>
    Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        string? associatedDataContext);

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a compact binary versioned AEAD payload.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        AuthenticatedContext associatedData);

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a compact binary versioned AEAD payload bound to raw AAD bytes.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData);

    /// <summary>
    /// Encrypts and authenticates a plaintext byte span into a compact binary versioned AEAD payload bound to a UTF-8 AAD context string.
    /// </summary>
    /// <param name="plaintext">The plaintext secret bytes to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        string? associatedDataContext);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext string into a compact binary versioned AEAD payload, scrubbing intermediate plaintext bytes.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        AuthenticatedContext associatedData);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext string into a compact binary versioned AEAD payload bound to raw AAD bytes.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData);

    /// <summary>
    /// Encrypts and authenticates a UTF-8 plaintext string into a compact binary versioned AEAD payload bound to a UTF-8 AAD context string.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to protect.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string bound to the authentication tag.</param>
    /// <returns>A <see cref="Result{T}"/> containing the binary versioned AEAD payload on success.</returns>
    Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        string? associatedDataContext);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope using the reconstructed external AAD and optional expected key version.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version (<c>&gt; 0</c> enforces exact header match; <c>&lt;= 0</c> accepts any loaded version in the key ring).</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope using raw external AAD bytes and optional expected key version.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope using a UTF-8 AAD context string and optional expected key version.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope directly into a zeroizable <see cref="ISecretBuffer"/>.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted <see cref="ISecretBuffer"/> on success.</returns>
    Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope directly into a zeroizable <see cref="ISecretBuffer"/> using raw AAD bytes.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted <see cref="ISecretBuffer"/> on success.</returns>
    Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope directly into a zeroizable <see cref="ISecretBuffer"/> using a UTF-8 AAD context string.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted <see cref="ISecretBuffer"/> on success.</returns>
    Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload using external <see cref="AuthenticatedContext"/> AAD.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload produced by <see cref="ProtectToBytes(ReadOnlySpan{byte}, string, AuthenticatedContext)"/>.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload using raw AAD bytes.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload using a UTF-8 AAD context string.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext byte array on success.</returns>
    Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope into a UTF-8 string,
    /// scrubbing intermediate decrypted byte buffers via <c>ZeroMemory</c> before returning.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope into a UTF-8 string using raw AAD bytes.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a <c>v1.&lt;base64url&gt;</c> envelope into a UTF-8 string using a UTF-8 AAD context string.
    /// </summary>
    /// <param name="ciphertextEnvelope">The persisted <c>v1.&lt;base64url&gt;</c> envelope string.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload into a UTF-8 string, scrubbing intermediate buffers.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The external authenticated context (AAD) to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload into a UTF-8 string using raw AAD bytes.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedData">The raw associated data bytes to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0);

    /// <summary>
    /// Decrypts and authenticates a compact binary versioned AEAD payload into a UTF-8 string using a UTF-8 AAD context string.
    /// </summary>
    /// <param name="ciphertextPayload">The binary versioned AEAD payload.</param>
    /// <param name="purpose">The non-empty cryptographic purpose label used for HKDF subkey domain separation.</param>
    /// <param name="associatedDataContext">The UTF-8 associated data context string to verify.</param>
    /// <param name="expectedKeyVersion">Optional expected key version.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success.</returns>
    Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0);
}
