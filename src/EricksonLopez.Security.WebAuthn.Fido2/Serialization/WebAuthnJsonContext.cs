// Copyright © Erickson Lopez. MIT License.

using System.Text.Json.Serialization;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

namespace EricksonLopez.Security.WebAuthn.Fido2.Serialization;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(CollectedClientData))]
internal sealed partial class WebAuthnJsonContext : JsonSerializerContext
{
}
