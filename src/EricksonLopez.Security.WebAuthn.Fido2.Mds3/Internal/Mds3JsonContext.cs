// Copyright © Erickson Lopez. MIT License.

using System.Text.Json.Serialization;

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Internal;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(AuthenticatorMetadata))]
[JsonSerializable(typeof(AuthenticatorStatusReport))]
internal sealed partial class Mds3JsonContext : JsonSerializerContext
{
}
