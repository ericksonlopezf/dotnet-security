// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Internal;

using EricksonLopez.Security.Abstractions.Primitives;

internal sealed record VaultKeyData(KeyMetadata Metadata, byte[] KeyBytes);
