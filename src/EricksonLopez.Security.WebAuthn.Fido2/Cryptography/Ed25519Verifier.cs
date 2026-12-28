// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Cryptography;

using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

/// <summary>
/// Implements strict RFC 8032 / Project Wycheproof Ed25519 cryptographic signature verification
/// with cofactor-8 small-order torsion rejection.
/// </summary>
internal static class Ed25519Verifier
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger D = Mod(-121665 * ModInverse(121666, P), P);
    private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);

    private static readonly Point BasePoint;

    static Ed25519Verifier()
    {
        var yB = Mod(4 * ModInverse(5, P), P);
        var u = Mod(yB * yB - 1, P);
        var v = Mod(D * yB * yB + 1, P);
        var x2 = Mod(u * ModInverse(v, P), P);
        var xB = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (Mod(xB * xB - x2, P) != BigInteger.Zero)
        {
            xB = Mod(xB * SqrtM1, P);
        }

        if (!xB.IsEven)
        {
            xB = P - xB;
        }

        BasePoint = new Point(xB, yB);
    }

    /// <summary>
    /// Validates that a 32-byte Ed25519 public key represents a canonical curve point and is not a small-order 8-torsion point.
    /// </summary>
    /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
    /// <returns><see langword="true"/> if the public key is canonical and not small-order; otherwise, <see langword="false"/>.</returns>
    public static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey)
    {
        if (!TryDecompressPoint(publicKey, out var aPoint))
        {
            return false;
        }

        return !IsSmallOrderPoint(aPoint);
    }

    /// <summary>
    /// Verifies an RFC 8032 Ed25519 signature, rejecting non-canonical encodings and small-order torsion points.
    /// </summary>
    /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
    /// <param name="message">The signed message bytes.</param>
    /// <param name="signature">The 64-byte Ed25519 signature (R || S).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        var rBytes = signature[..32];
        var sBytes = signature[32..];

        // S must be strictly in [0, L)
        var s = DecodeLittleEndian(sBytes);
        if (s >= L || s < BigInteger.Zero)
        {
            return false;
        }

        // Decompress public key A and reject small-order torsion points ([8]A == O)
        if (!TryDecompressPoint(publicKey, out var aPoint) || IsSmallOrderPoint(aPoint))
        {
            return false;
        }

        // Decompress signature point R and reject small-order torsion points ([8]R == O)
        if (!TryDecompressPoint(rBytes, out var rPoint) || IsSmallOrderPoint(rPoint))
        {
            return false;
        }

        // Compute k = SHA-512(R || A || M) mod L without allocating a contiguous message buffer
        Span<byte> hash = stackalloc byte[64];
        using (var sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            sha512.AppendData(rBytes);
            sha512.AppendData(publicKey);
            sha512.AppendData(message);
            sha512.GetHashAndReset(hash);
        }

        var k = Mod(DecodeLittleEndian(hash), L);

        // Verify strict cofactorless equation [S]B == R + [k]A (which also guarantees [8][S]B == [8]R + [8][k]A
        // while rejecting mixed-order torsion perturbations per Project Wycheproof / RFC 8032 strict mode)
        var sb = ScalarMul(BasePoint, s);
        var ka = ScalarMul(aPoint, k);
        var rka = PointAdd(rPoint, ka);

        return sb.X == rka.X && sb.Y == rka.Y;
    }

    private static bool IsSmallOrderPoint(Point point)
    {
        var eightP = ScalarMul(point, 8);
        return eightP.X == BigInteger.Zero && eightP.Y == BigInteger.One;
    }

    private static bool TryDecompressPoint(ReadOnlySpan<byte> bytes, out Point point)
    {
        point = default;
        if (bytes.Length != 32)
        {
            return false;
        }

        // Bit 255 is the sign of x
        int sign = (bytes[31] >> 7) & 1;

        // Mask out sign bit to obtain y
        Span<byte> yBytes = stackalloc byte[32];
        bytes.CopyTo(yBytes);
        yBytes[31] &= 0x7F;

        var y = DecodeLittleEndian(yBytes);
        if (y >= P)
        {
            return false;
        }

        // x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
        var u = Mod(y * y - 1, P);
        var v = Mod(D * y * y + 1, P);
        var x2 = Mod(u * ModInverse(v, P), P);

        if (x2 == BigInteger.Zero)
        {
            if (sign != 0)
            {
                return false;
            }

            point = new Point(BigInteger.Zero, y);
            return true;
        }

        var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (Mod(x * x - x2, P) != BigInteger.Zero)
        {
            x = Mod(x * SqrtM1, P);
        }

        if (Mod(x * x - x2, P) != BigInteger.Zero)
        {
            return false; // Not a square mod p
        }

        int xSign = (int)(x & BigInteger.One);
        if (xSign != sign)
        {
            x = P - x;
        }

        point = new Point(x, y);
        return true;
    }

    private static Point PointAdd(Point p1, Point p2)
    {
        var x1 = p1.X;
        var y1 = p1.Y;
        var x2 = p2.X;
        var y2 = p2.Y;

        var dxy = Mod(D * x1 * x2 * y1 * y2, P);
        var numX = Mod(x1 * y2 + y1 * x2, P);
        var denX = Mod(BigInteger.One + dxy, P);
        var x3 = Mod(numX * ModInverse(denX, P), P);

        var numY = Mod(y1 * y2 + x1 * x2, P);
        var denY = Mod(BigInteger.One - dxy, P);
        var y3 = Mod(numY * ModInverse(denY, P), P);

        return new Point(x3, y3);
    }

    private static Point ScalarMul(Point point, BigInteger scalar)
    {
        var result = new Point(BigInteger.Zero, BigInteger.One); // Identity
        var current = point;
        var s = scalar;

        while (s > BigInteger.Zero)
        {
            if (!s.IsEven)
            {
                result = PointAdd(result, current);
            }

            current = PointAdd(current, current);
            s >>= 1;
        }

        return result;
    }

    private static BigInteger Mod(BigInteger a, BigInteger m)
    {
        var r = a % m;
        return r < BigInteger.Zero ? r + m : r;
    }

    private static BigInteger ModInverse(BigInteger a, BigInteger m) =>
        BigInteger.ModPow(Mod(a, m), m - 2, m);

    private static BigInteger DecodeLittleEndian(ReadOnlySpan<byte> bytes)
    {
        Span<byte> buffer = stackalloc byte[bytes.Length + 1];
        bytes.CopyTo(buffer);
        buffer[bytes.Length] = 0;
        return new BigInteger(buffer);
    }

    private readonly struct Point
    {
        public BigInteger X { get; }

        public BigInteger Y { get; }

        public Point(BigInteger x, BigInteger y)
        {
            X = x;
            Y = y;
        }
    }
}
