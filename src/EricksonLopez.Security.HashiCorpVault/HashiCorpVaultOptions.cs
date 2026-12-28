// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault;

using System;
using System.Diagnostics;

/// <summary>
/// Specifies configuration options for connecting to HashiCorp Vault.
/// </summary>
[DebuggerDisplay("VaultUrl = {VaultUrl}, TransitMount = {TransitMountPath}, KvMount = {KvMountPath}, Token = [REDACTED], SecretId = [REDACTED]")]
public sealed class HashiCorpVaultOptions
{
    /// <summary>
    /// Gets or sets the HashiCorp Vault server base URL.
    /// </summary>
    /// <value>
    /// An absolute HTTPS URI (for example, <c>https://vault.internal:8200/</c>), or a loopback HTTP URI when
    /// <see cref="AllowInsecureHttpForLocalTesting"/> is <see langword="true"/>. The default value is <see langword="null"/>.
    /// </value>
    public Uri? VaultUrl { get; set; }

    /// <summary>
    /// Gets or sets the Vault Transit secrets engine mount path.
    /// </summary>
    /// <value>
    /// A mount identifier containing only ASCII letters, digits, hyphens, and underscores. The default value is <c>"transit"</c>.
    /// </value>
    public string TransitMountPath { get; set; } = "transit";

    /// <summary>
    /// Gets or sets the Vault Transit Key Encryption Key (KEK) name used to envelope-wrap Data Encryption Keys.
    /// </summary>
    /// <value>
    /// A Transit key name containing only ASCII letters, digits, hyphens, and underscores. The default value is <c>"master-kek"</c>.
    /// </value>
    public string TransitKeyName { get; set; } = "master-kek";

    /// <summary>
    /// Gets or sets the Vault KV v2 secrets engine mount path.
    /// </summary>
    /// <value>
    /// A mount identifier containing only ASCII letters, digits, hyphens, and underscores. The default value is <c>"secret"</c>.
    /// </value>
    public string KvMountPath { get; set; } = "secret";

    /// <summary>
    /// Gets or sets an optional relative path prefix for secrets and keys stored inside the KV v2 mount.
    /// </summary>
    /// <value>
    /// A relative path prefix without traversal segments or leading slashes (for example, <c>"app-security/"</c>).
    /// The default value is <see cref="string.Empty"/>.
    /// </value>
    public string SecretPathPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the static Vault authentication token sent in the <c>X-Vault-Token</c> header.
    /// </summary>
    /// <value>
    /// A static Vault token, or <see langword="null"/> when authenticating via AppRole (<see cref="RoleId"/> and <see cref="SecretId"/>).
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? Token { get; set; }

    /// <summary>
    /// Gets or sets the AppRole Role ID for automated authentication against Vault.
    /// </summary>
    /// <value>The AppRole role identifier, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? RoleId { get; set; }

    /// <summary>
    /// Gets or sets the AppRole Secret ID for automated authentication against Vault.
    /// </summary>
    /// <value>The AppRole secret identifier, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? SecretId { get; set; }

    /// <summary>
    /// Gets or sets the mount path for the Vault AppRole authentication backend.
    /// </summary>
    /// <value>
    /// An auth mount identifier containing only ASCII letters, digits, hyphens, and underscores. The default value is <c>"approle"</c>.
    /// </value>
    public string AppRoleMountPath { get; set; } = "approle";

    /// <summary>
    /// Gets or sets an optional Vault Enterprise namespace sent in the <c>X-Vault-Namespace</c> header.
    /// </summary>
    /// <value>
    /// A namespace identifier free of control characters and leading/trailing whitespace, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? Namespace { get; set; }

    /// <summary>
    /// Gets or sets an optional pre-configured <see cref="System.Net.Http.HttpClient"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed <see cref="System.Net.Http.HttpClient"/> (for example, configured with mTLS client certificates),
    /// or <see langword="null"/> to create an internal client with a 30-second timeout. The default value is <see langword="null"/>.
    /// </value>
    public System.Net.Http.HttpClient? HttpClient { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether cleartext <c>http://</c> connections to loopback addresses
    /// (<c>127.0.0.1</c>, <c>localhost</c>, <c>[::1]</c>) are permitted for local testing.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to allow loopback HTTP URLs for local testing; <see langword="false"/> to enforce HTTPS unconditionally.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowInsecureHttpForLocalTesting { get; set; }

    /// <summary>
    /// Returns a diagnostic string representation of the options with authentication credentials redacted.
    /// </summary>
    /// <returns>A string describing the Vault configuration without exposing <see cref="Token"/> or <see cref="SecretId"/>.</returns>
    public override string ToString() =>
        $"HashiCorpVaultOptions {{ VaultUrl = {VaultUrl}, TransitMountPath = {TransitMountPath}, TransitKeyName = {TransitKeyName}, KvMountPath = {KvMountPath}, Token = [REDACTED], SecretId = [REDACTED] }}";
}
