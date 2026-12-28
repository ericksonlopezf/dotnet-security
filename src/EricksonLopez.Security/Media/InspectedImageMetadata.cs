// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Media;

/// <summary>
/// Represents the verified MIME type, pixel dimensions, byte size, and SHA-256 digest of a binary-inspected raster image.
/// </summary>
/// <param name="MimeType">The verified canonical MIME type (<c>image/png</c>, <c>image/jpeg</c>, <c>image/gif</c>, or <c>image/webp</c>).</param>
/// <param name="WidthPx">The verified pixel width extracted from binary container headers.</param>
/// <param name="HeightPx">The verified pixel height extracted from binary container headers.</param>
/// <param name="ByteSize">The exact byte length of the image payload.</param>
/// <param name="Sha256Hex">The lowercase 64-character SHA-256 hex digest of the payload.</param>
public sealed record InspectedImageMetadata(
    string MimeType,
    int WidthPx,
    int HeightPx,
    int ByteSize,
    string Sha256Hex);
