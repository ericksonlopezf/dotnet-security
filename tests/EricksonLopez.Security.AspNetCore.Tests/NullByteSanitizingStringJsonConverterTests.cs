// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Hosting;
using EricksonLopez.Security.AspNetCore.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class NullByteSanitizingStringJsonConverterTests
{
    [Fact]
    public void DefaultRejectMode_RejectsNullBytesInValuesAndDictionaryKeys_PreventingIdentifierSmuggling_SEC106()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new NullByteSanitizingStringJsonConverter((NullByteHandling)99));

        var rejectOptions = new JsonSerializerOptions();
        rejectOptions.Converters.Add(new NullByteSanitizingStringJsonConverter());

        // 1. Clean payloads and dictionaries deserialize and serialize cleanly
        var cleanPayload = JsonSerializer.Deserialize<SampleNullBytePayload>("{\"Name\":\"AcmeCorp\",\"Notes\":\"Clean text\"}", rejectOptions);
        cleanPayload.Should().NotBeNull();
        cleanPayload!.Name.Should().Be("AcmeCorp");

        var cleanDict = JsonSerializer.Deserialize<Dictionary<string, string>>("{\"role\":\"user\"}", rejectOptions);
        cleanDict.Should().ContainKey("role").WhoseValue.Should().Be("user");
        JsonSerializer.Serialize(cleanDict, rejectOptions).Should().Be("{\"role\":\"user\"}");

        // 2. Embedded NUL in string value ("ad\u0000min") throws JsonException instead of collapsing to "admin" (ANTI-17)!
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<SampleNullBytePayload>("{\"Name\":\"ad\\u0000min\",\"Notes\":\"ok\"}", rejectOptions));

        Assert.Throws<JsonException>(() =>
            JsonSerializer.Serialize(new SampleNullBytePayload("ad\0min", null), rejectOptions));

        // 3. Embedded NUL in Dictionary<string, string> property key throws JsonException!
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<Dictionary<string, string>>("{\"ad\\u0000min\":\"true\"}", rejectOptions));

        var badKeyDict = new Dictionary<string, string> { ["ad\0min"] = "true" };
        Assert.Throws<JsonException>(() => JsonSerializer.Serialize(badKeyDict, rejectOptions));
    }

    [Fact]
    public void ExplicitStripMode_StripsNullBytesInValuesAndDictionaryKeys_SEC106()
    {
        var stripOptions = new JsonSerializerOptions();
        var converter = new NullByteSanitizingStringJsonConverter(NullByteHandling.Strip);
        converter.Handling.Should().Be(NullByteHandling.Strip);
        stripOptions.Converters.Add(converter);

        const string maliciousJson = "{\"Name\":\"Acme\\u0000Corp\",\"Notes\":\"Clean text\"}";
        var parsed = JsonSerializer.Deserialize<SampleNullBytePayload>(maliciousJson, stripOptions);

        parsed.Should().NotBeNull();
        parsed!.Name.Should().Be("AcmeCorp");
        parsed.Notes.Should().Be("Clean text");

        var serialized = JsonSerializer.Serialize(new SampleNullBytePayload("Hello\0World", null), stripOptions);
        serialized.Should().Contain("\"HelloWorld\"");
        serialized.Should().NotContain("\\u0000");

        var parsedDict = JsonSerializer.Deserialize<Dictionary<string, string>>(
            "{\"k\\u0000ey\":\"val\\u0000ue\"}",
            stripOptions);
        parsedDict.Should().ContainKey("key").WhoseValue.Should().Be("value");

        var serializedDict = JsonSerializer.Serialize(
            new Dictionary<string, string> { ["k\0ey"] = "val\0ue" },
            stripOptions);
        serializedDict.Should().Be("{\"key\":\"value\"}");
    }

    [Fact]
    public void TmpfsSecretConfigurationProvider_EnforcesDotfilesMaxFileSizeAndExternalSymlinkRejection_SEC105()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"el-tmpfs-{Guid.NewGuid():N}");
        var outsideDir = Path.Combine(Path.GetTempPath(), $"el-outside-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(outsideDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "Security__Jwt__SigningKey"), "super-secret-value\r\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(tempDir, "..data"), "ignored-k8s-symlink", Encoding.UTF8);

            var config = new ConfigurationBuilder()
                .AddTmpfsSecrets(opts =>
                {
                    opts.DirectoryPath = tempDir;
                    opts.ReloadOnChange = false;
                })
                .Build();

            config["Security:Jwt:SigningKey"].Should().Be("super-secret-value");
            config["..data"].Should().BeNull();

            // 1. Oversized secret file (> 64 KiB default or custom MaxSecretFileSizeBytes) rejected BEFORE allocating full text!
            var oversizedDir = Path.Combine(tempDir, "oversized-sub");
            Directory.CreateDirectory(oversizedDir);
            File.WriteAllBytes(Path.Combine(oversizedDir, "HugeSecret"), new byte[1025]);

            Assert.Throws<InvalidOperationException>(() =>
                new ConfigurationBuilder()
                    .AddTmpfsSecrets(opts =>
                    {
                        opts.DirectoryPath = oversizedDir;
                        opts.MaxSecretFileSizeBytes = 1024;
                        opts.ReloadOnChange = false;
                    })
                    .Build());

            // 2. External symlink escaping root secret directory rejected fail-closed
            var outsideFile = Path.Combine(outsideDir, "shadow-secret.txt");
            File.WriteAllText(outsideFile, "root:x:0:0", Encoding.UTF8);

            var symlinkDir = Path.Combine(tempDir, "symlink-sub");
            Directory.CreateDirectory(symlinkDir);
            var escapingSymlinkPath = Path.Combine(symlinkDir, "EscapingSecret");

            bool symlinkCreated = false;
            try
            {
                File.CreateSymbolicLink(escapingSymlinkPath, outsideFile);
                symlinkCreated = true;
            }
            catch (IOException)
            {
                // Windows host without SeCreateSymbolicLinkPrivilege / Developer Mode enabled.
            }
            catch (UnauthorizedAccessException)
            {
                // Windows host without symlink creation privilege.
            }

            if (symlinkCreated)
            {
                Assert.Throws<InvalidOperationException>(() =>
                    new ConfigurationBuilder()
                        .AddTmpfsSecrets(opts =>
                        {
                            opts.DirectoryPath = symlinkDir;
                            opts.ReloadOnChange = false;
                        })
                        .Build());
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
            Directory.Delete(outsideDir, recursive: true);
        }
    }

    [Fact]
    public async Task KestrelDualPortExtensions_DefaultsInternalToLoopbackFailsClosedWithoutTlsAndEnforcesLocalPortGuard()
    {
        var services = new ServiceCollection().BuildServiceProvider();
        var kestrel = new KestrelServerOptions { ApplicationServices = services };
        var perimeter = new KestrelPerimeterOptions { Enabled = false };

        perimeter.InternalBindAddress.Should().Be(IPAddress.Loopback);
        perimeter.AllowInsecurePlaintextHttp.Should().BeFalse();

        KestrelDualPortExtensions.ApplyHardening(kestrel, perimeter);
        kestrel.AddServerHeader.Should().BeFalse();
        kestrel.Limits.MaxRequestBodySize.Should().Be(1_048_576L);

        // 1. Enabled = true without TLS certificate fails closed unless AllowInsecurePlaintextHttp = true
        Assert.Throws<InvalidOperationException>(() =>
            KestrelDualPortExtensions.ApplyHardening(
                new KestrelServerOptions { ApplicationServices = services },
                new KestrelPerimeterOptions { Enabled = true }));

        Assert.Throws<FileNotFoundException>(() =>
            KestrelDualPortExtensions.ApplyHardening(
                new KestrelServerOptions { ApplicationServices = services },
                new KestrelPerimeterOptions { Enabled = true, CertificatePath = "/nonexistent/cert.pfx" }));

        // Explicit AllowInsecurePlaintextHttp = true binds cleanly
        var plaintextKestrel = new KestrelServerOptions { ApplicationServices = services };
        KestrelDualPortExtensions.ApplyHardening(
            plaintextKestrel,
            new KestrelPerimeterOptions { Enabled = true, AllowInsecurePlaintextHttp = true });

        // 2. RequireInternalPort(9445) checks HttpContext.Connection.LocalPort (defeating Host header spoofing on port 8445!)
        Assert.Throws<ArgumentOutOfRangeException>(() => KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext(), 0));

        var conventionBuilder = new TestEndpointConventionBuilder();
        conventionBuilder.RequireInternalPort(9445);
        var endpoint = conventionBuilder.Build(_ =>
        {
            _.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        // Spoofed Host: internal:9445 arriving on public port 8445 -> 403 Forbidden!
        var publicPortCtx = new DefaultHttpContext();
        publicPortCtx.Connection.LocalPort = 8445;
        publicPortCtx.Request.Host = new HostString("internal", 9445);
        KestrelDualPortExtensions.IsInternalPortRequest(publicPortCtx, 9445).Should().BeFalse();
        await endpoint.RequestDelegate!(publicPortCtx);
        publicPortCtx.Response.StatusCode.Should().Be(StatusCodes.Status403Forbidden);

        // Authentic request arriving on internal TCP listener port 9445 -> 200 OK!
        var internalPortCtx = new DefaultHttpContext();
        internalPortCtx.Connection.LocalPort = 9445;
        KestrelDualPortExtensions.IsInternalPortRequest(internalPortCtx, 9445).Should().BeTrue();
        await endpoint.RequestDelegate!(internalPortCtx);
        internalPortCtx.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
    }

    private sealed class TestEndpointConventionBuilder : IEndpointConventionBuilder
    {
        private readonly List<Action<EndpointBuilder>> _conventions = [];
        private readonly List<Action<EndpointBuilder>> _finallyConventions = [];

        public void Add(Action<EndpointBuilder> convention) => _conventions.Add(convention);

        public void Finally(Action<EndpointBuilder> finallyConvention) => _finallyConventions.Add(finallyConvention);

        public Endpoint Build(RequestDelegate requestDelegate)
        {
            var builder = new RouteEndpointBuilder(
                requestDelegate,
                Microsoft.AspNetCore.Routing.Patterns.RoutePatternFactory.Parse("/internal/metrics"),
                order: 0);

            foreach (var convention in _conventions)
            {
                convention(builder);
            }

            foreach (var finallyConvention in _finallyConventions)
            {
                finallyConvention(builder);
            }

            return builder.Build();
        }
    }
}
