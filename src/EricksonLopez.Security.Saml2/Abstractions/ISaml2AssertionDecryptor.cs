// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Abstractions;

using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EricksonLopez.Result;

/// <summary>
/// Defines the contract for decrypting SAML 2.0 <c>&lt;saml:EncryptedAssertion&gt;</c> XML payloads.
/// </summary>
public interface ISaml2AssertionDecryptor
{
    /// <summary>
    /// Decrypts an encrypted assertion element using the Service Provider's private key when no outer signature was verified.
    /// </summary>
    /// <param name="encryptedAssertionElement">The <c>&lt;saml:EncryptedAssertion&gt;</c> XML element.</param>
    /// <param name="decryptionCertificate">The certificate containing the SP private key.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the decrypted <c>&lt;saml:Assertion&gt;</c> XML element on success,
    /// or a failure <see cref="Error"/> when decryption or policy validation fails.
    /// </returns>
    /// <exception cref="System.ArgumentNullException">
    /// <paramref name="encryptedAssertionElement"/> or <paramref name="decryptionCertificate"/> is <see langword="null"/>.
    /// </exception>
    Result<XmlElement> DecryptAssertion(XmlElement encryptedAssertionElement, X509Certificate2 decryptionCertificate);

    /// <summary>
    /// Decrypts an encrypted assertion element using the Service Provider's private key with outer-response signature verification context.
    /// </summary>
    /// <param name="encryptedAssertionElement">The <c>&lt;saml:EncryptedAssertion&gt;</c> XML element.</param>
    /// <param name="decryptionCertificate">The certificate containing the SP private key.</param>
    /// <param name="outerResponseSignatureVerified">
    /// <see langword="true"/> if the enclosing <c>&lt;samlp:Response&gt;</c> signature was cryptographically verified prior to decryption;
    /// <see langword="false"/> if the outer response is unsigned (in which case only authenticated <c>AES-GCM</c> content encryption is permitted).
    /// </param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the decrypted <c>&lt;saml:Assertion&gt;</c> XML element on success,
    /// or a failure <see cref="Error"/> when decryption or policy validation fails.
    /// </returns>
    /// <exception cref="System.ArgumentNullException">
    /// <paramref name="encryptedAssertionElement"/> or <paramref name="decryptionCertificate"/> is <see langword="null"/>.
    /// </exception>
    Result<XmlElement> DecryptAssertion(
        XmlElement encryptedAssertionElement,
        X509Certificate2 decryptionCertificate,
        bool outerResponseSignatureVerified) =>
        DecryptAssertion(encryptedAssertionElement, decryptionCertificate);
}
