// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Media;

namespace EricksonLopez.Security.Showcase.Support;

public sealed record SecurityShowcaseAuditRecord(
    string OperationId,
    string TenantId,
    string KeyIdentifierValue,
    int SecretVersion,
    VersionedSecretEnvelope SecretEnvelope,
    InspectedImageMetadata ImageMetadata,
    DateTimeOffset RecordedAtUtc,
    Dictionary<string, string> Attributes);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(SecurityShowcaseAuditRecord))]
[JsonSerializable(typeof(KeyRotatedEvent))]
[JsonSerializable(typeof(KeyRevokedEvent))]
[JsonSerializable(typeof(ApiKeyCreatedEvent))]
[JsonSerializable(typeof(ApiKeyRevokedEvent))]
[JsonSerializable(typeof(SecretRotatedEvent))]
[JsonSerializable(typeof(SecurityPolicyViolatedEvent))]
[JsonSerializable(typeof(VersionedSecretEnvelope))]
[JsonSerializable(typeof(GeneratedBackupCode))]
[JsonSerializable(typeof(IssuedServiceCredential))]
[JsonSerializable(typeof(InspectedImageMetadata))]
[JsonSerializable(typeof(Dictionary<string, string>))]
public sealed partial class SecurityShowcaseJsonContext : JsonSerializerContext
{
}
