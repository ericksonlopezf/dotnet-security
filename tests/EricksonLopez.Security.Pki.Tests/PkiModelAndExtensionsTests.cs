// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class PkiModelAndExtensionsTests
{
    [Fact]
    public void CertificateRevocationStatus_EnumValues_AreCorrect()
    {
        ((int)CertificateRevocationStatus.Valid).Should().Be(0);
        ((int)CertificateRevocationStatus.Revoked).Should().Be(1);
        ((int)CertificateRevocationStatus.Unknown).Should().Be(2);
    }

    [Fact]
    public void CertificateValidationOptions_Defaults_AreCorrect()
    {
        var options = new CertificateValidationOptions();

        options.RevocationMode.Should().Be(X509RevocationMode.Online);
        options.RevocationFlag.Should().Be(X509RevocationFlag.EntireChain);
        options.CustomTrustAnchors.Should().NotBeNull().And.BeEmpty();
        options.IntermediateCertificates.Should().BeNull();
        options.RequiredExtendedKeyUsages.Should().NotBeNull().And.BeEmpty();
        options.MinimumRsaKeySize.Should().Be(2048);
        options.MinimumEcdsaKeySize.Should().Be(256);
        options.UrlRetrievalTimeout.Should().Be(TimeSpan.FromSeconds(5));
        options.DisableCertificateDownloads.Should().BeTrue();
        options.AllowNetworkRetrieval.Should().BeFalse();
    }

    [Fact]
    public void CertificateValidationOptions_PropertiesAndSecurityBounds_WorkCorrectly()
    {
        var customList = new List<X509Certificate2>();
        var intermediates = new List<X509Certificate2>();
        var options = new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            RevocationFlag = X509RevocationFlag.EndCertificateOnly,
            CustomTrustAnchors = customList,
            IntermediateCertificates = intermediates,
            ExpectedHostName = "api.internal",
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1",
            MinimumRsaKeySize = 4096,
            MinimumEcdsaKeySize = 384,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(10),
            AllowNetworkRetrieval = true
        };

        options.RevocationMode.Should().Be(X509RevocationMode.NoCheck);
        options.RevocationFlag.Should().Be(X509RevocationFlag.EndCertificateOnly);
        options.CustomTrustAnchors.Should().BeSameAs(customList);
        options.IntermediateCertificates.Should().BeSameAs(intermediates);
        options.ExpectedHostName.Should().Be("api.internal");
        options.RequiredExtendedKeyUsageOid.Should().Be("1.3.6.1.5.5.7.3.1");
        options.MinimumRsaKeySize.Should().Be(4096);
        options.MinimumEcdsaKeySize.Should().Be(384);
        options.UrlRetrievalTimeout.Should().Be(TimeSpan.FromSeconds(10));
        options.AllowNetworkRetrieval.Should().BeTrue();
        options.DisableCertificateDownloads.Should().BeFalse();

        Assert.Throws<ArgumentOutOfRangeException>(() => options.MinimumRsaKeySize = 1024);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MinimumEcdsaKeySize = 224);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UrlRetrievalTimeout = TimeSpan.Zero);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UrlRetrievalTimeout = TimeSpan.FromSeconds(31));
    }

    [Fact]
    public void SecurityPkiServiceCollectionExtensions_AddSecurityPki_RegistersServicesAndResolvesTimeProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        var returnedServices = services.AddSecurityPki();

        returnedServices.Should().BeSameAs(services);

        using var provider = services.BuildServiceProvider();
        var validator1 = provider.GetService<ICertificateChainValidator>();
        var validator2 = provider.GetService<ICertificateChainValidator>();

        validator1.Should().NotBeNull();
        validator1.Should().BeOfType<CertificateChainValidator>();
        validator1.Should().BeSameAs(validator2);
    }

    [Fact]
    public void SecurityPkiServiceCollectionExtensions_AddSecurityPki_NullServices_ThrowsArgumentNullException()
    {
        IServiceCollection services = null!;
        var ex = Assert.Throws<ArgumentNullException>("services", () => services.AddSecurityPki());
        ex.StackTrace.Should().NotContain("AddSingleton").And.NotContain("Action");

        var configureInvoked = false;
        var ex2 = Assert.Throws<ArgumentNullException>("services", () => services.AddSecurityPki(_ => configureInvoked = true));
        ex2.ParamName.Should().Be("services");
        configureInvoked.Should().BeFalse();
    }
}
