// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud;

/// <summary>
/// Specifies configuration options for connecting to Google Cloud KMS (including Cloud HSM) and Secret Manager.
/// </summary>
public sealed class GoogleCloudSecurityOptions
{
    /// <summary>
    /// Gets or sets the Google Cloud project identifier.
    /// </summary>
    /// <value>A Google Cloud project identifier (for example, <c>"acme-security-prod"</c>), or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? ProjectId { get; set; }

    /// <summary>
    /// Gets or sets the Google Cloud KMS location identifier.
    /// </summary>
    /// <value>A KMS location identifier such as <c>"global"</c> or <c>"us-east1"</c>. The default value is <c>"global"</c>.</value>
    public string LocationId { get; set; } = "global";

    /// <summary>
    /// Gets or sets the default Google Cloud KMS key ring identifier.
    /// </summary>
    /// <value>The key ring identifier (for example, <c>"signing-keys"</c>), or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? KeyRingId { get; set; }

    /// <summary>
    /// Gets or sets the Google Cloud KMS crypto key identifier used for envelope encryption of keys stored in Secret Manager.
    /// </summary>
    /// <value>The KMS crypto key identifier, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? KmsCryptoKeyId { get; set; }

    /// <summary>
    /// Gets or sets an alias for <see cref="KmsCryptoKeyId"/>.
    /// </summary>
    /// <value>The value of <see cref="KmsCryptoKeyId"/>. The default value is <see langword="null"/>.</value>
    public string? CryptoKeyId
    {
        get => KmsCryptoKeyId;
        set => KmsCryptoKeyId = value;
    }

    /// <summary>
    /// Gets or sets an optional prefix for secret names in Google Cloud Secret Manager for namespace isolation.
    /// </summary>
    /// <value>A prefix prepended to normalized secret names. The default value is <see cref="string.Empty"/>.</value>
    public string SecretPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="Google.Cloud.SecretManager.V1.SecretManagerServiceClient"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed Secret Manager client that takes precedence over creating a new client, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Google.Cloud.SecretManager.V1.SecretManagerServiceClient? SecretManagerClient { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="Google.Cloud.Kms.V1.KeyManagementServiceClient"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed KMS client that takes precedence over creating a new client, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Google.Cloud.Kms.V1.KeyManagementServiceClient? KmsClient { get; set; }
}
