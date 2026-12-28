// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure;

using System;
using EricksonLopez.Security.Abstractions.KeyManagement;

/// <summary>
/// Specifies configuration options for connecting to Azure Key Vault services.
/// </summary>
public sealed class AzureKeyVaultOptions
{
    /// <summary>
    /// Gets or sets the Azure Key Vault HTTPS URI.
    /// </summary>
    /// <value>An absolute HTTPS URI such as <c>https://my-vault.vault.azure.net/</c>, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public Uri? VaultUri { get; set; }

    /// <summary>
    /// Gets or sets an optional secret name prefix for namespace isolation in Azure Key Vault.
    /// </summary>
    /// <value>A prefix prepended to normalized secret names (for example, <c>app-</c>). The default value is <see cref="string.Empty"/>.</value>
    public string SecretPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the custom Azure <see cref="global::Azure.Core.TokenCredential"/> for authenticating against Azure Key Vault.
    /// </summary>
    /// <value>
    /// A token credential, or <see langword="null"/> to use <see cref="global::Azure.Identity.DefaultAzureCredential"/> when
    /// <see cref="VaultUri"/> is provided. The default value is <see langword="null"/>.
    /// </value>
    public global::Azure.Core.TokenCredential? Credential { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="global::Azure.Security.KeyVault.Secrets.SecretClient"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed client that takes precedence over creating a new client from <see cref="VaultUri"/>, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public global::Azure.Security.KeyVault.Secrets.SecretClient? SecretClient { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="global::Azure.Security.KeyVault.Keys.KeyClient"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed client that takes precedence over creating a new client from <see cref="VaultUri"/>, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public global::Azure.Security.KeyVault.Keys.KeyClient? KeyClient { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="global::Azure.Security.KeyVault.Keys.Cryptography.CryptographyClient"/>
    /// used to wrap and unwrap Data Encryption Keys (DEKs).
    /// </summary>
    /// <value>A caller-managed cryptography client, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public global::Azure.Security.KeyVault.Keys.Cryptography.CryptographyClient? CryptographyClient { get; set; }

    /// <summary>
    /// Gets or sets the full HTTPS identifier URI of the Azure Key Vault Key Encryption Key (KEK) used for envelope DEK wrapping.
    /// </summary>
    /// <value>An absolute HTTPS URI such as <c>https://my-vault.vault.azure.net/keys/master-kek</c>, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public Uri? KeyEncryptionKeyId { get; set; }

    /// <summary>
    /// Gets or sets the name of the Azure Key Vault Key Encryption Key (KEK) within <see cref="VaultUri"/> or <see cref="KeyClient"/>.
    /// </summary>
    /// <value>
    /// The KEK name (for example, <c>master-kek</c>) used when <see cref="CryptographyClient"/> and <see cref="KeyEncryptionKeyId"/> are not set,
    /// or <see langword="null"/>. The default value is <see langword="null"/>.
    /// </value>
    public string? KeyEncryptionKeyName { get; set; }

    /// <summary>
    /// Gets or sets the Azure Key Vault key wrap algorithm used with <see cref="CryptographyClient"/>.
    /// </summary>
    /// <value>
    /// The key wrapping algorithm. The default value is <see cref="global::Azure.Security.KeyVault.Keys.Cryptography.KeyWrapAlgorithm.RsaOaep256"/>.
    /// </value>
    public global::Azure.Security.KeyVault.Keys.Cryptography.KeyWrapAlgorithm KeyWrapAlgorithm { get; set; } =
        global::Azure.Security.KeyVault.Keys.Cryptography.KeyWrapAlgorithm.RsaOaep256;

    /// <summary>
    /// Gets or sets an optional <see cref="IKmsKeyWrappingProvider"/> used to wrap and unwrap DEKs with AAD binding.
    /// </summary>
    /// <value>
    /// A custom KMS key wrapping provider that takes precedence over <see cref="CryptographyClient"/>, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public IKmsKeyWrappingProvider? KeyWrappingProvider { get; set; }
}
