// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Hosting;

using System;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Provides extension methods for hardening Kestrel with <c>AddServerHeader = false</c>, strict 1 MiB default body ceilings,
/// loopback-isolated internal S2S/admin listeners, fail-closed TLS verification, and spoof-proof <see cref="ConnectionInfo.LocalPort"/> endpoint guards.
/// </summary>
public static class KestrelDualPortExtensions
{
    /// <summary>
    /// Applies Kestrel perimeter hardening and optional dual-port listener separation bound from <paramref name="configuration"/>.
    /// </summary>
    /// <param name="webHostBuilder">The web host builder to configure.</param>
    /// <param name="configuration">The application configuration root.</param>
    /// <param name="configure">Optional delegate overriding <see cref="KestrelPerimeterOptions"/>.</param>
    /// <returns>The configured <see cref="IWebHostBuilder"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="webHostBuilder"/> or <paramref name="configuration"/> is <see langword="null"/>.</exception>
    public static IWebHostBuilder UseHardenedDualPortKestrel(
        this IWebHostBuilder webHostBuilder,
        IConfiguration configuration,
        Action<KestrelPerimeterOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(webHostBuilder);
        ArgumentNullException.ThrowIfNull(configuration);

        var perimeterOptions = BuildPerimeterOptions(configuration, configure);

        return webHostBuilder.ConfigureKestrel(kestrel =>
        {
            ApplyHardening(kestrel, perimeterOptions);
        });
    }

    /// <summary>
    /// Applies Kestrel perimeter hardening directly onto a <see cref="KestrelServerOptions"/> instance.
    /// </summary>
    /// <param name="kestrel">The Kestrel server options.</param>
    /// <param name="options">The perimeter configuration options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="kestrel"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// <see cref="KestrelPerimeterOptions.Enabled"/> is <see langword="true"/> and ports are invalid or colliding,
    /// or a TLS certificate is required and missing.
    /// </exception>
    /// <exception cref="FileNotFoundException">A non-empty <see cref="KestrelPerimeterOptions.CertificatePath"/> does not exist on disk.</exception>
    public static void ApplyHardening(KestrelServerOptions kestrel, KestrelPerimeterOptions options)
    {
        ArgumentNullException.ThrowIfNull(kestrel);
        ArgumentNullException.ThrowIfNull(options);

        kestrel.AddServerHeader = false;
        kestrel.Limits.MaxRequestBodySize = options.DefaultMaxRequestBodySize;

        if (!options.Enabled)
        {
            return;
        }

        if (options.PublicPort is <= 0 or > 65535)
        {
            throw new InvalidOperationException($"Kestrel PublicPort ({options.PublicPort}) must be between 1 and 65535.");
        }

        if (options.InternalS2SPort is <= 0 or > 65535)
        {
            throw new InvalidOperationException($"Kestrel InternalS2SPort ({options.InternalS2SPort}) must be between 1 and 65535.");
        }

        if (options.PublicPort == options.InternalS2SPort)
        {
            throw new InvalidOperationException("Kestrel PublicPort and InternalS2SPort must be distinct TCP ports.");
        }

        bool hasConfiguredCertPath = !string.IsNullOrWhiteSpace(options.CertificatePath);
        if (hasConfiguredCertPath && !File.Exists(options.CertificatePath))
        {
            throw new FileNotFoundException(
                "Configured Kestrel perimeter TLS certificate file was not found.",
                options.CertificatePath);
        }

        bool hasCertFile = hasConfiguredCertPath && File.Exists(options.CertificatePath);
        if (!hasCertFile && !options.AllowInsecurePlaintextHttp)
        {
            throw new InvalidOperationException(
                "Kestrel dual-port perimeter requires a valid TLS PKCS#12 certificate (CertificatePath) unless AllowInsecurePlaintextHttp is explicitly enabled.");
        }

        kestrel.ListenAnyIP(options.PublicPort, listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2;
            if (hasCertFile)
            {
                listen.UseHttps(options.CertificatePath!, options.CertificatePassword);
            }
        });

        var internalAddress = options.InternalBindAddress ?? IPAddress.Loopback;
        kestrel.Listen(internalAddress, options.InternalS2SPort, listen =>
        {
            listen.Protocols = HttpProtocols.Http2;
            if (hasCertFile)
            {
                listen.UseHttps(https =>
                {
                    https.ServerCertificate = X509CertificateLoader.LoadPkcs12FromFile(
                        options.CertificatePath!,
                        options.CertificatePassword);
                    if (options.RequireClientCertificateOnInternalPort)
                    {
                        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    }
                });
            }
        });
    }

    /// <summary>
    /// Restricts the decorated endpoint(s) strictly to TCP connections accepted on <paramref name="port"/> by inspecting
    /// <see cref="ConnectionInfo.LocalPort"/> (immune to HTTP <c>Host</c> header spoofing), returning HTTP <c>403 Forbidden</c> otherwise.
    /// </summary>
    /// <typeparam name="TBuilder">The endpoint convention builder type.</typeparam>
    /// <param name="builder">The endpoint convention builder to guard.</param>
    /// <param name="port">The required local TCP listener port (for example, <c>9445</c>).</param>
    /// <returns>The <paramref name="builder"/> instance for fluent chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="port"/> is outside <c>[1..65535]</c>.</exception>
    public static TBuilder RequireInternalPort<TBuilder>(this TBuilder builder, int port)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "Internal TCP port must be between 1 and 65535.");
        }

        builder.Finally(endpointBuilder =>
        {
            var inner = endpointBuilder.RequestDelegate;
            if (inner is not null)
            {
                endpointBuilder.RequestDelegate = context =>
                {
                    if (context.Connection.LocalPort != port)
                    {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        return Task.CompletedTask;
                    }

                    return inner(context);
                };
            }
        });

        return builder;
    }

    /// <summary>
    /// Evaluates whether <paramref name="context"/> arrived on the expected transport-level local TCP <paramref name="port"/>.
    /// </summary>
    /// <param name="context">The active HTTP context.</param>
    /// <param name="port">The expected local TCP listener port.</param>
    /// <returns><see langword="true"/> if <see cref="ConnectionInfo.LocalPort"/> equals <paramref name="port"/>; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="port"/> is outside <c>[1..65535]</c>.</exception>
    public static bool IsInternalPortRequest(HttpContext context, int port)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "Internal TCP port must be between 1 and 65535.");
        }

        return context.Connection.LocalPort == port;
    }

    internal static KestrelPerimeterOptions BuildPerimeterOptions(
        IConfiguration configuration,
        Action<KestrelPerimeterOptions>? configure = null)
    {
        var opts = new KestrelPerimeterOptions();
        var section = configuration.GetSection(KestrelPerimeterOptions.SectionName);
        if (bool.TryParse(section[nameof(KestrelPerimeterOptions.Enabled)], out var enabled))
        {
            opts.Enabled = enabled;
        }

        if (int.TryParse(section[nameof(KestrelPerimeterOptions.PublicPort)], out var pubPort) && pubPort is > 0 and <= 65535)
        {
            opts.PublicPort = pubPort;
        }

        if (int.TryParse(section[nameof(KestrelPerimeterOptions.InternalS2SPort)], out var s2sPort) && s2sPort is > 0 and <= 65535)
        {
            opts.InternalS2SPort = s2sPort;
        }

        var bindAddr = section[nameof(KestrelPerimeterOptions.InternalBindAddress)];
        if (!string.IsNullOrWhiteSpace(bindAddr) && IPAddress.TryParse(bindAddr.Trim(), out var parsedIp))
        {
            opts.InternalBindAddress = parsedIp;
        }

        if (long.TryParse(section[nameof(KestrelPerimeterOptions.DefaultMaxRequestBodySize)], out var maxBody) && maxBody > 0)
        {
            opts.DefaultMaxRequestBodySize = maxBody;
        }

        var certPath = section[nameof(KestrelPerimeterOptions.CertificatePath)];
        if (!string.IsNullOrWhiteSpace(certPath))
        {
            opts.CertificatePath = certPath;
        }

        var certPwd = section[nameof(KestrelPerimeterOptions.CertificatePassword)];
        if (!string.IsNullOrEmpty(certPwd))
        {
            opts.CertificatePassword = certPwd;
        }

        if (bool.TryParse(section[nameof(KestrelPerimeterOptions.AllowInsecurePlaintextHttp)], out var allowPlaintext))
        {
            opts.AllowInsecurePlaintextHttp = allowPlaintext;
        }

        if (bool.TryParse(section[nameof(KestrelPerimeterOptions.RequireClientCertificateOnInternalPort)], out var reqClientCert))
        {
            opts.RequireClientCertificateOnInternalPort = reqClientCert;
        }

        configure?.Invoke(opts);
        return opts;
    }
}
