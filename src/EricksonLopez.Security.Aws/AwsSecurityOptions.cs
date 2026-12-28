// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws;

/// <summary>
/// Specifies configuration options for connecting to AWS Key Management Service (KMS) and Secrets Manager.
/// </summary>
public sealed class AwsSecurityOptions
{
    /// <summary>
    /// Gets or sets the AWS region system name.
    /// </summary>
    /// <value>An AWS region identifier such as <c>"us-east-1"</c>. The default value is <c>"us-east-1"</c>.</value>
    public string Region { get; set; } = "us-east-1";

    /// <summary>
    /// Gets or sets the default AWS KMS customer managed key ID or ARN used for envelope encryption.
    /// </summary>
    /// <value>The KMS key identifier or ARN, or <see langword="null"/> if not configured. The default value is <see langword="null"/>.</value>
    public string? KmsKeyId { get; set; }

    /// <summary>
    /// Gets or sets an optional secret name prefix for namespace isolation in AWS Secrets Manager.
    /// </summary>
    /// <value>A prefix prepended to normalized secret names (such as <c>"prod/"</c>). The default value is <see cref="string.Empty"/>.</value>
    public string SecretPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets optional explicit AWS credentials for SDK client construction.
    /// </summary>
    /// <value>
    /// Custom AWS credentials, or <see langword="null"/> to use the default AWS SDK credential resolution chain.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Amazon.Runtime.AWSCredentials? Credentials { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="Amazon.SecretsManager.IAmazonSecretsManager"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed Secrets Manager client that takes precedence over creating a new client, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Amazon.SecretsManager.IAmazonSecretsManager? SecretsManagerClient { get; set; }

    /// <summary>
    /// Gets or sets an explicit pre-configured <see cref="Amazon.KeyManagementService.IAmazonKeyManagementService"/> instance.
    /// </summary>
    /// <value>
    /// A caller-managed KMS client that takes precedence over creating a new client, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Amazon.KeyManagementService.IAmazonKeyManagementService? KmsClient { get; set; }
}
