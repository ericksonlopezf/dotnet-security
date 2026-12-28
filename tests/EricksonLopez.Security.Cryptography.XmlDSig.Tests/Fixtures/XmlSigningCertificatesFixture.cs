// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig.Tests.Fixtures;

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public sealed class XmlSigningCertificatesFixture : IDisposable
{
    public X509Certificate2 Cert { get; }
    public X509Certificate2 PublicOnlyCert { get; }
    public RSA Rsa { get; }

    public XmlSigningCertificatesFixture()
    {
        Rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=EricksonLopez Fiscal Signing, O=EricksonLopez, C=DO",
            Rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        using var rawCert = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddYears(1));

        var pfx = rawCert.Export(X509ContentType.Pfx);
        Cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
        PublicOnlyCert = X509CertificateLoader.LoadCertificate(rawCert.RawData);
    }

    public void Dispose()
    {
        Cert.Dispose();
        PublicOnlyCert.Dispose();
        Rsa.Dispose();
    }
}
