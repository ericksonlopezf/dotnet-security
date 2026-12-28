// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ArchitectureTests;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Analyzers;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Azure;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.XmlDSig;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.Mediator;
using EricksonLopez.Security.Mfa;
using EricksonLopez.Security.Network;
using EricksonLopez.Security.OpenTelemetry;
using EricksonLopez.Security.Pki;
using EricksonLopez.Security.Privacy.Hibp.Clients;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Testing.Logging;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.ZeroTrust;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Xunit;

[Trait("Category", "Architecture")]
public sealed class ArchitectureRulesTests
{
    private static readonly Assembly AbstractionsAssembly = typeof(ISecret).Assembly;
    private static readonly Assembly CoreAssembly = typeof(AesGcmEncryptionEngine).Assembly;
    private static readonly Assembly CryptographyAssembly = typeof(HmacBlindIndexService).Assembly;
    private static readonly Assembly Pkcs11Assembly = typeof(Pkcs11SessionManager).Assembly;
    private static readonly Assembly XmlDSigAssembly = typeof(XmlDigitalSignatureService).Assembly;
    private static readonly Assembly MfaAssembly = typeof(TotpService).Assembly;
    private static readonly Assembly ZeroTrustAssembly = typeof(AbacPolicyEngine).Assembly;
    private static readonly Assembly ZeroTrustPostgreSqlAssembly = typeof(PostgreSqlTokenRevocationStore).Assembly;
    private static readonly Assembly MediatorAssembly = typeof(ZeroTrustAuthorizationBehavior<,>).Assembly;
    private static readonly Assembly NetworkAssembly = typeof(SafeSocketsHttpHandler).Assembly;
    private static readonly Assembly PkiAssembly = typeof(CertificateChainValidator).Assembly;
    private static readonly Assembly PrivacyHibpAssembly = typeof(HaveIBeenPwnedClient).Assembly;
    private static readonly Assembly Saml2Assembly = typeof(Saml2Service).Assembly;
    private static readonly Assembly WebAuthnFido2Assembly = typeof(WebAuthnCeremonyService).Assembly;
    private static readonly Assembly WebAuthnFido2Mds3Assembly = typeof(HttpMds3MetadataService).Assembly;
    private static readonly Assembly AspNetCoreAssembly = typeof(SecurityHeadersMiddleware).Assembly;
    private static readonly Assembly AzureAssembly = typeof(AzureKeyVaultOptions).Assembly;
    private static readonly Assembly AwsAssembly = typeof(AwsSecurityOptions).Assembly;
    private static readonly Assembly GoogleCloudAssembly = typeof(GoogleCloudSecurityOptions).Assembly;
    private static readonly Assembly HashiCorpVaultAssembly = typeof(HashiCorpVaultOptions).Assembly;
    private static readonly Assembly OpenTelemetryAssembly = typeof(SecurityOpenTelemetryExtensions).Assembly;
    private static readonly Assembly TestingAssembly = typeof(FakeLogger<>).Assembly;
    private static readonly Assembly AnalyzersAssembly = typeof(DiagnosticIds).Assembly;

    private static readonly Assembly[] AllProductionAssemblies =
    [
        AbstractionsAssembly,
        CoreAssembly,
        CryptographyAssembly,
        Pkcs11Assembly,
        XmlDSigAssembly,
        MfaAssembly,
        ZeroTrustAssembly,
        ZeroTrustPostgreSqlAssembly,
        MediatorAssembly,
        NetworkAssembly,
        PkiAssembly,
        PrivacyHibpAssembly,
        Saml2Assembly,
        WebAuthnFido2Assembly,
        WebAuthnFido2Mds3Assembly,
        AspNetCoreAssembly,
        AzureAssembly,
        AwsAssembly,
        GoogleCloudAssembly,
        HashiCorpVaultAssembly,
        OpenTelemetryAssembly,
        TestingAssembly,
        AnalyzersAssembly,
    ];

    private static readonly Assembly[] CoreAndDomainAssemblies =
    [
        CoreAssembly,
        CryptographyAssembly,
        Pkcs11Assembly,
        XmlDSigAssembly,
        MfaAssembly,
        ZeroTrustAssembly,
        NetworkAssembly,
        PkiAssembly,
        PrivacyHibpAssembly,
        Saml2Assembly,
        WebAuthnFido2Assembly,
        WebAuthnFido2Mds3Assembly,
    ];

    private static readonly Assembly[] CloudAdapterAssemblies =
    [
        AzureAssembly,
        AwsAssembly,
        GoogleCloudAssembly,
        HashiCorpVaultAssembly,
    ];

    [Fact]
    public void ArchitectureSuite_AllProductionAssemblies_CoversAll23DistinctAssemblies()
    {
        Assert.Equal(23, AllProductionAssemblies.Length);
        Assert.Equal(23, AllProductionAssemblies.Select(a => a.GetName().Name).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void Abstractions_ShouldDependOnlyOn_BclAndEricksonLopezResult()
    {
        var referencedNames = AbstractionsAssembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        foreach (var refName in referencedNames)
        {
            var isBcl = refName == "System" ||
                        refName.StartsWith("System.", StringComparison.Ordinal) ||
                        refName is "netstandard" or "mscorlib" or "Microsoft.CSharp";
            var isAllowedContract = refName == "EricksonLopez.Result";

            Assert.True(
                isBcl || isAllowedContract,
                $"EricksonLopez.Security.Abstractions referenced forbidden dependency '{refName}'. Only BCL and EricksonLopez.Result are allowed (INV-14).");
        }
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void CoreAndDomainAssemblies_ShouldNeverDependOn_AspNetCoreMediatorCloudAdaptersOrCloudSdks()
    {
        string[] forbiddenExactNames =
        [
            "EricksonLopez.Security.AspNetCore",
            "EricksonLopez.Security.Mediator",
            "EricksonLopez.Mediator",
            "EricksonLopez.Security.Azure",
            "EricksonLopez.Security.Aws",
            "EricksonLopez.Security.GoogleCloud",
            "EricksonLopez.Security.HashiCorpVault",
            "EricksonLopez.Security.OpenTelemetry",
            "EricksonLopez.Security.Testing",
            "EricksonLopez.Security.Analyzers",
            "OpenTelemetry",
        ];

        string[] forbiddenPrefixes =
        [
            "Microsoft.AspNetCore",
            "Azure.",
            "AWSSDK.",
            "Google.Cloud.",
            "Google.Api.",
            "OpenTelemetry.",
        ];

        foreach (var assembly in CoreAndDomainAssemblies)
        {
            var assemblyName = assembly.GetName().Name;
            var referenced = assembly.GetReferencedAssemblies()
                .Select(a => a.Name ?? string.Empty)
                .ToList();

            foreach (var refName in referenced)
            {
                Assert.False(
                    forbiddenExactNames.Contains(refName, StringComparer.Ordinal),
                    $"Domain assembly '{assemblyName}' must never depend on '{refName}'.");

                foreach (var prefix in forbiddenPrefixes)
                {
                    Assert.False(
                        refName.StartsWith(prefix, StringComparison.Ordinal),
                        $"Domain assembly '{assemblyName}' must never depend on '{refName}' (prefix '{prefix}').");
                }
            }
        }
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void CloudAdaptersAndMediator_ShouldNotCrossDependOrReferenceAspNetCore()
    {
        var cloudNames = CloudAdapterAssemblies
            .Select(a => a.GetName().Name!)
            .ToArray();

        foreach (var adapter in CloudAdapterAssemblies)
        {
            var ownName = adapter.GetName().Name!;
            var referenced = adapter.GetReferencedAssemblies()
                .Select(a => a.Name ?? string.Empty)
                .ToList();

            Assert.DoesNotContain("EricksonLopez.Security.AspNetCore", referenced);
            Assert.DoesNotContain("EricksonLopez.Security.Mediator", referenced);
            Assert.DoesNotContain(referenced, r => r.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));

            foreach (var peerCloudName in cloudNames)
            {
                if (peerCloudName == ownName)
                {
                    continue;
                }

                Assert.DoesNotContain(peerCloudName, referenced);
            }
        }

        var mediatorRefs = MediatorAssembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        Assert.DoesNotContain("EricksonLopez.Security.AspNetCore", mediatorRefs);
        Assert.DoesNotContain(mediatorRefs, r => r.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));
        foreach (var cloudName in cloudNames)
        {
            Assert.DoesNotContain(cloudName, mediatorRefs);
        }
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void SecurityEngines_ShouldBeSealed()
    {
        var failingTypes = GetNonAbstractClassesWithNameSuffix(CoreAndDomainAssemblies, "Engine")
            .Where(static t => !t.IsSealed)
            .Select(static t => t.FullName ?? t.Name)
            .OrderBy(static name => name, StringComparer.Ordinal)
            .ToArray();

        Assert.True(failingTypes.Length == 0, string.Join(", ", failingTypes));
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void SecurityServices_ShouldBeSealed()
    {
        var failingTypes = GetNonAbstractClassesWithNameSuffix(CoreAndDomainAssemblies, "Service")
            .Where(static t => !t.IsSealed)
            .Select(static t => t.FullName ?? t.Name)
            .OrderBy(static name => name, StringComparer.Ordinal)
            .ToArray();

        Assert.True(failingTypes.Length == 0, string.Join(", ", failingTypes));
    }

    [Fact]
    [UnconditionalSuppressMessage("Trimming", "IL2026:RequiresUnreferencedCode", Justification = "Reflection used for architectural verification in test harness.")]
    public void Interfaces_AcrossAll22Assemblies_ShouldStartWith_I()
    {
        var failingInterfaces = AllProductionAssemblies
            .SelectMany(static a => a.GetTypes())
            .Where(static t => t.IsInterface && !t.Name.StartsWith('I'))
            .Select(static t => t.FullName ?? t.Name)
            .OrderBy(static name => name, StringComparer.Ordinal)
            .ToArray();

        Assert.True(
            failingInterfaces.Length == 0,
            $"All interfaces across all 23 production assemblies must start with 'I'. Failing types: {string.Join(", ", failingInterfaces)}");
    }

    [RequiresUnreferencedCode("Reflection used for architectural verification in test harness.")]
    private static IEnumerable<Type> GetNonAbstractClassesWithNameSuffix(IEnumerable<Assembly> assemblies, string suffix)
    {
        foreach (var assembly in assemblies)
        {
            foreach (var type in assembly.GetTypes())
            {
                if (!type.IsClass ||
                    type.IsAbstract ||
                    typeof(Delegate).IsAssignableFrom(type) ||
                    type.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false))
                {
                    continue;
                }

                var rawName = type.Name;
                var arityIndex = rawName.IndexOf('`');
                var simpleName = arityIndex >= 0 ? rawName.AsSpan(0, arityIndex) : rawName.AsSpan();
                if (simpleName.EndsWith(suffix.AsSpan(), StringComparison.Ordinal))
                {
                    yield return type;
                }
            }
        }
    }

    [Fact]
    public void Repository_CheckStandard2AStrongNameKeyPair_EnforcesPublicAndKeypairCryptographicParity()
    {
        var currentDir = new DirectoryInfo(AppContext.BaseDirectory);
        while (currentDir != null && !File.Exists(Path.Combine(currentDir.FullName, "Directory.Build.props")))
        {
            currentDir = currentDir.Parent;
        }

        Assert.NotNull(currentDir);

        var publicSnkPath = Path.Combine(currentDir.FullName, "EricksonLopez.public.snk");
        Assert.True(File.Exists(publicSnkPath), "EricksonLopez.public.snk must exist in the repository root.");
        var pubBytes = File.ReadAllBytes(publicSnkPath);
        Assert.Equal(160, pubBytes.Length);
        Assert.Equal(0x06, pubBytes[12]);
        Assert.Equal("RSA1", Encoding.ASCII.GetString(pubBytes, 20, 4));

        var keypairSnkPath = Path.Combine(currentDir.FullName, "EricksonLopez.snk");
        Assert.True(File.Exists(keypairSnkPath), "EricksonLopez.snk must exist in the repository root under Standard 2A.");
        var privBytes = File.ReadAllBytes(keypairSnkPath);
        Assert.Equal(596, privBytes.Length);
        Assert.Equal(0x07, privBytes[0]);
        Assert.Equal("RSA2", Encoding.ASCII.GetString(privBytes, 8, 4));

        // Verify exact 132-byte RSA public exponent + 1024-bit modulus parity between public blob and Standard 2A keypair
        Assert.True(
            pubBytes.AsSpan(28, 132).SequenceEqual(privBytes.AsSpan(16, 132)),
            "EricksonLopez.snk RSA public exponent and modulus must match EricksonLopez.public.snk byte-for-byte.");

        var snkFiles = Directory.GetFiles(currentDir.FullName, "*.snk", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
                        !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            .ToList();

        foreach (var snkFile in snkFiles)
        {
            var isCanonical = string.Equals(Path.GetFullPath(snkFile), Path.GetFullPath(publicSnkPath), StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(Path.GetFullPath(snkFile), Path.GetFullPath(keypairSnkPath), StringComparison.OrdinalIgnoreCase);
            Assert.True(isCanonical, $"Unexpected strong-name key file detected outside Standard 2A root pair: {snkFile}");
        }
    }
}
