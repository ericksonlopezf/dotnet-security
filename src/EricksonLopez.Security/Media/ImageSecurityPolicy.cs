// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Media;

/// <summary>
/// Defines maximum byte size, pixel dimension bounds, format allowlists, and decompression-bomb ceilings for <see cref="BinaryImageInspector"/>.
/// </summary>
public sealed class ImageSecurityPolicy
{
    /// <summary>
    /// Gets a shared default policy (2 MiB max size, 4096x4096 px max dimensions, 16,777,216 max total pixels).
    /// </summary>
    public static ImageSecurityPolicy Default { get; } = new();

    /// <summary>
    /// Gets or sets the maximum allowed payload size in bytes.
    /// </summary>
    /// <value>A positive integer byte limit. The default value is <c>2,097,152</c> bytes (2 MiB).</value>
    public int MaxBytes { get; set; } = 2 * 1024 * 1024;

    /// <summary>
    /// Gets or sets the maximum allowed width in pixels.
    /// </summary>
    /// <value>A positive integer pixel width ceiling. The default value is <c>4096</c> pixels.</value>
    public int MaxWidthPx { get; set; } = 4096;

    /// <summary>
    /// Gets or sets the maximum allowed height in pixels.
    /// </summary>
    /// <value>A positive integer pixel height ceiling. The default value is <c>4096</c> pixels.</value>
    public int MaxHeightPx { get; set; } = 4096;

    /// <summary>
    /// Gets or sets the maximum total pixel area (<c>Width * Height</c>) to block decompression bombs.
    /// </summary>
    /// <value>A positive integer total pixel limit. The default value is <c>16,777,216</c> pixels (<c>4096 * 4096</c>).</value>
    public long MaxTotalPixels { get; set; } = 4096L * 4096L;

    /// <summary>
    /// Gets or sets a value indicating whether WebP images (<c>image/webp</c>) are accepted alongside PNG and JPEG.
    /// </summary>
    /// <value><see langword="true"/> to permit WebP images; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool AllowWebP { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether GIF images (<c>image/gif</c>) are accepted alongside PNG and JPEG.
    /// </summary>
    /// <value><see langword="true"/> to permit GIF images; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool AllowGif { get; set; } = true;
}
