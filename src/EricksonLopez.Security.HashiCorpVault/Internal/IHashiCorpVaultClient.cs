// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Internal;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines the internal contract for communicating with HashiCorp Vault HTTP API.
/// </summary>
internal interface IHashiCorpVaultClient : IDisposable
{
    ValueTask<Result<string>> ReadKvSecretAsync(string secretName, CancellationToken cancellationToken);
    ValueTask<Result> WriteKvSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken);
    ValueTask<Result<VaultKeyData>> ReadKeyDataAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken);
    ValueTask<Result> WriteKeyDataAsync(KeyIdentifier keyId, KeyVersion version, KeyMetadata metadata, byte[] keyBytes, CancellationToken cancellationToken);
    ValueTask<Result> UpdateKeyStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken);
    ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListKeyMetadataAsync(KeyPurpose? purpose, CancellationToken cancellationToken);
}
