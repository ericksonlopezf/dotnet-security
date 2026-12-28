// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Cryptography;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Abstractions;

/// <summary>
/// Decrypts SAML 2.0 <c>&lt;saml:EncryptedAssertion&gt;</c> structures with Bleichenbacher and CBC padding-oracle mitigations.
/// </summary>
public sealed class Saml2AssertionDecryptor : ISaml2AssertionDecryptor
{
    private const string XmlEncNamespace = "http://www.w3.org/2001/04/xmlenc#";
    private const string XmlEnc11Namespace = "http://www.w3.org/2009/xmlenc11#";
    private const string XmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const string Saml2AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";

    private const string RsaOaepMgf1pUrl = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
    private const string RsaOaep11Url = "http://www.w3.org/2009/xmlenc11#rsa-oaep";

    private const string Aes128GcmUrl = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    private const string Aes192GcmUrl = "http://www.w3.org/2009/xmlenc11#aes192-gcm";
    private const string Aes256GcmUrl = "http://www.w3.org/2009/xmlenc11#aes256-gcm";

    private const int MinimumRsaKeySizeBits = 2048;
    private const int AesGcmNonceLengthBytes = 12;
    private const int AesGcmTagLengthBytes = 16;
    private const string GenericDecryptionErrorMessage = "Failed to decrypt SAML assertion.";

    /// <inheritdoc />
    public Result<XmlElement> DecryptAssertion(XmlElement encryptedAssertionElement, X509Certificate2 decryptionCertificate) =>
        DecryptAssertion(encryptedAssertionElement, decryptionCertificate, outerResponseSignatureVerified: false);

    /// <inheritdoc />
    public Result<XmlElement> DecryptAssertion(
        XmlElement encryptedAssertionElement,
        X509Certificate2 decryptionCertificate,
        bool outerResponseSignatureVerified)
    {
        ArgumentNullException.ThrowIfNull(encryptedAssertionElement);
        ArgumentNullException.ThrowIfNull(decryptionCertificate);

        if (!decryptionCertificate.HasPrivateKey)
        {
            return Result<XmlElement>.Failure(SecurityError.InvalidKey("Decryption certificate has no private key."));
        }

        using var rsaKey = decryptionCertificate.GetRSAPrivateKey();
        if (rsaKey is null || rsaKey.KeySize < MinimumRsaKeySizeBits)
        {
            return Result<XmlElement>.Failure(SecurityError.InvalidKey($"Decryption certificate does not contain a valid >= {MinimumRsaKeySizeBits}-bit RSA private key."));
        }

        byte[]? keyBytes = null;
        byte[]? decryptedBytes = null;

        try
        {
            XmlElement? encryptedDataElement = FindDirectChildElement(encryptedAssertionElement, "EncryptedData", XmlEncNamespace);
            if (encryptedDataElement is null)
            {
                return Result<XmlElement>.Failure(SecurityError.InvalidToken("No <xenc:EncryptedData> found in EncryptedAssertion."));
            }

            var ownerDoc = encryptedAssertionElement.OwnerDocument!;
            var encryptedXml = new EncryptedXml(ownerDoc);

            var encryptedData = new EncryptedData();
            encryptedData.LoadXml(encryptedDataElement);

            var dataAlg = encryptedData.EncryptionMethod?.KeyAlgorithm;
            if (string.IsNullOrEmpty(dataAlg))
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    "EncryptedData is missing a required EncryptionMethod algorithm."));
            }

            if (!TryResolveContentAlgorithm(dataAlg, out bool isAesGcm, out int expectedKeySizeBytes))
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    $"Unsupported or insecure content encryption algorithm '{dataAlg}' is prohibited."));
            }

            if (!isAesGcm && !outerResponseSignatureVerified)
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    "Unauthenticated AES-CBC content encryption is prohibited when the outer SAML Response is unsigned. Use AES-GCM or sign the enclosing SAML Response."));
            }

            if (encryptedData.CipherData?.CipherValue is not { Length: > 0 } cipherPayload)
            {
                return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
            }

            // Locate EncryptedKey either inside EncryptedData/KeyInfo or as a peer child of EncryptedAssertion
            if (!TryExtractEncryptedKey(encryptedAssertionElement, encryptedData, out var encryptedKey, out var encryptedKeyElement))
            {
                return Result<XmlElement>.Failure(SecurityError.DecryptionFailed("Could not resolve symmetric decryption key for EncryptedAssertion."));
            }

            var keyAlg = encryptedKey!.EncryptionMethod?.KeyAlgorithm;
            if (string.IsNullOrEmpty(keyAlg))
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    "EncryptedKey is missing a required EncryptionMethod algorithm. RSA-OAEP must be explicitly specified."));
            }

            if (!string.Equals(keyAlg, RsaOaepMgf1pUrl, StringComparison.Ordinal) &&
                !string.Equals(keyAlg, RsaOaep11Url, StringComparison.Ordinal))
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    $"Insecure key transport algorithm '{keyAlg}' is prohibited. RSA-OAEP is required to prevent Bleichenbacher padding oracle attacks."));
            }

            if (encryptedKey.CipherData?.CipherValue is not { Length: > 0 } wrappedKeyBytes)
            {
                return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
            }

            if (!TryResolveOaepPadding(keyAlg, encryptedKeyElement, out var oaepPadding))
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Decryption",
                    "Unsupported RSA-OAEP digest or MGF1 hash configuration."));
            }

            keyBytes = rsaKey.Decrypt(wrappedKeyBytes, oaepPadding);
            if (keyBytes.Length != expectedKeySizeBytes)
            {
                return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
            }

            if (isAesGcm)
            {
                if (cipherPayload.Length <= AesGcmNonceLengthBytes + AesGcmTagLengthBytes)
                {
                    return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
                }

                int plaintextLen = cipherPayload.Length - AesGcmNonceLengthBytes - AesGcmTagLengthBytes;
                decryptedBytes = new byte[plaintextLen];

                using var aesGcm = new AesGcm(keyBytes, AesGcmTagLengthBytes);
                aesGcm.Decrypt(
                    cipherPayload.AsSpan(0, AesGcmNonceLengthBytes),
                    cipherPayload.AsSpan(AesGcmNonceLengthBytes, plaintextLen),
                    cipherPayload.AsSpan(AesGcmNonceLengthBytes + plaintextLen, AesGcmTagLengthBytes),
                    decryptedBytes);
            }
            else
            {
                using var aes = Aes.Create();
                aes.KeySize = expectedKeySizeBytes * 8;
                aes.Key = keyBytes;
                decryptedBytes = encryptedXml.DecryptData(encryptedData, aes);
            }

            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = 2_000_000,
            };

            using var stringReader = new StringReader(Encoding.UTF8.GetString(decryptedBytes));
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var decryptedDoc = new XmlDocument
            {
                XmlResolver = null,
                PreserveWhitespace = true,
            };
            decryptedDoc.Load(xmlReader);

            var rootElement = decryptedDoc.DocumentElement;
            if (rootElement is null ||
                !string.Equals(rootElement.LocalName, "Assertion", StringComparison.Ordinal) ||
                !string.Equals(rootElement.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
            {
                return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
            }

            return Result<XmlElement>.Success(rootElement);
        }
        catch
        {
            return Result<XmlElement>.Failure(SecurityError.DecryptionFailed(GenericDecryptionErrorMessage));
        }
        finally
        {
            if (keyBytes is not null)
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }

            if (decryptedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(decryptedBytes);
            }
        }
    }

    private static bool TryResolveContentAlgorithm(string algorithmUri, out bool isAesGcm, out int keySizeBytes)
    {
        switch (algorithmUri)
        {
            case Aes128GcmUrl:
                isAesGcm = true;
                keySizeBytes = 16;
                return true;
            case Aes192GcmUrl:
                isAesGcm = true;
                keySizeBytes = 24;
                return true;
            case Aes256GcmUrl:
                isAesGcm = true;
                keySizeBytes = 32;
                return true;
            case EncryptedXml.XmlEncAES128Url:
                isAesGcm = false;
                keySizeBytes = 16;
                return true;
            case EncryptedXml.XmlEncAES192Url:
                isAesGcm = false;
                keySizeBytes = 24;
                return true;
            case EncryptedXml.XmlEncAES256Url:
                isAesGcm = false;
                keySizeBytes = 32;
                return true;
            default:
                isAesGcm = false;
                keySizeBytes = 0;
                return false;
        }
    }

    private static bool TryExtractEncryptedKey(
        XmlElement encryptedAssertionElement,
        EncryptedData encryptedData,
        out EncryptedKey? encryptedKey,
        out XmlElement? encryptedKeyElement)
    {
        encryptedKey = null;
        encryptedKeyElement = null;

        if (encryptedData.KeyInfo is not null)
        {
            foreach (KeyInfoClause clause in encryptedData.KeyInfo)
            {
                if (clause is KeyInfoEncryptedKey keyInfoEncryptedKey && keyInfoEncryptedKey.EncryptedKey is not null)
                {
                    encryptedKey = keyInfoEncryptedKey.EncryptedKey;
                    encryptedKeyElement = encryptedKey.GetXml();
                    return true;
                }
            }
        }

        var peerEncryptedKeyElem = FindDirectChildElement(encryptedAssertionElement, "EncryptedKey", XmlEncNamespace);
        if (peerEncryptedKeyElem is not null)
        {
            var parsedKey = new EncryptedKey();
            parsedKey.LoadXml(peerEncryptedKeyElem);
            encryptedKey = parsedKey;
            encryptedKeyElement = peerEncryptedKeyElem;
            return true;
        }

        return false;
    }

    private static bool TryResolveOaepPadding(string keyAlgorithm, XmlElement? encryptedKeyElement, out RSAEncryptionPadding padding)
    {
        padding = RSAEncryptionPadding.OaepSHA1;
        XmlElement? encMethodElem = encryptedKeyElement is null
            ? null
            : FindDirectChildElement(encryptedKeyElement, "EncryptionMethod", XmlEncNamespace);

        if (encMethodElem is null)
        {
            return true;
        }

        string? digestAlg = null;
        string? mgfAlg = null;
        foreach (XmlNode child in encMethodElem.ChildNodes)
        {
            if (child is not XmlElement childElem)
            {
                continue;
            }

            if (string.Equals(childElem.LocalName, "DigestMethod", StringComparison.Ordinal) &&
                string.Equals(childElem.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal))
            {
                digestAlg = childElem.GetAttribute("Algorithm");
            }
            else if (string.Equals(childElem.LocalName, "MGF", StringComparison.Ordinal) &&
                     string.Equals(childElem.NamespaceURI, XmlEnc11Namespace, StringComparison.Ordinal))
            {
                mgfAlg = childElem.GetAttribute("Algorithm");
            }
        }

        RSAEncryptionPadding resolvedDigest = digestAlg switch
        {
            null or "" or SignedXml.XmlDsigSHA1Url => RSAEncryptionPadding.OaepSHA1,
            SignedXml.XmlDsigSHA256Url => RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA384Url => RSAEncryptionPadding.OaepSHA384,
            SignedXml.XmlDsigSHA512Url => RSAEncryptionPadding.OaepSHA512,
            _ => null!,
        };

        if (resolvedDigest is null)
        {
            return false;
        }

        if (string.Equals(keyAlgorithm, RsaOaepMgf1pUrl, StringComparison.Ordinal))
        {
            // xmlenc#rsa-oaep-mgf1p fixes MGF1 to SHA-1; .NET RSA.Decrypt pairs OAEP digest and MGF1 digest identically.
            if (resolvedDigest != RSAEncryptionPadding.OaepSHA1)
            {
                return false;
            }
        }
        else if (!string.IsNullOrEmpty(mgfAlg))
        {
            RSAEncryptionPadding? resolvedMgf = mgfAlg switch
            {
                "http://www.w3.org/2009/xmlenc11#mgf1sha1" => RSAEncryptionPadding.OaepSHA1,
                "http://www.w3.org/2009/xmlenc11#mgf1sha256" => RSAEncryptionPadding.OaepSHA256,
                "http://www.w3.org/2009/xmlenc11#mgf1sha384" => RSAEncryptionPadding.OaepSHA384,
                "http://www.w3.org/2009/xmlenc11#mgf1sha512" => RSAEncryptionPadding.OaepSHA512,
                _ => null,
            };

            if (resolvedMgf is null || resolvedMgf != resolvedDigest)
            {
                return false;
            }
        }

        padding = resolvedDigest;
        return true;
    }

    private static XmlElement? FindDirectChildElement(XmlElement parent, string localName, string namespaceUri)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement childElem &&
                string.Equals(childElem.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(childElem.NamespaceURI, namespaceUri, StringComparison.Ordinal))
            {
                return childElem;
            }
        }

        return null;
    }
}
