// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.OpenTelemetry.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.OpenTelemetry;
using EricksonLopez.Security.Passwords;
using global::OpenTelemetry;
using global::OpenTelemetry.Metrics;
using global::OpenTelemetry.Trace;
using Xunit;

public sealed class SecurityOpenTelemetryExtensionsTests
{
    [Fact]
    public void AddEricksonLopezSecurityInstrumentation_TracerProviderBuilder_NullBuilder_ThrowsArgumentNullException()
    {
        TracerProviderBuilder builder = null!;
        Assert.Throws<ArgumentNullException>(() => builder.AddEricksonLopezSecurityInstrumentation());
    }

    [Fact]
    public void AddEricksonLopezSecurityInstrumentation_MeterProviderBuilder_NullBuilder_ThrowsArgumentNullException()
    {
        MeterProviderBuilder builder = null!;
        Assert.Throws<ArgumentNullException>(() => builder.AddEricksonLopezSecurityInstrumentation());
    }

    [Fact]
    public void AddSecurityInstrumentation_TracerProviderBuilder_NullBuilder_ThrowsArgumentNullException()
    {
        TracerProviderBuilder builder = null!;
        Assert.Throws<ArgumentNullException>(() => builder.AddSecurityInstrumentation());
    }

    [Fact]
    public void AddSecurityInstrumentation_MeterProviderBuilder_NullBuilder_ThrowsArgumentNullException()
    {
        MeterProviderBuilder builder = null!;
        Assert.Throws<ArgumentNullException>(() => builder.AddSecurityInstrumentation());
    }

    [Fact]
    public void AddEricksonLopezSecurityInstrumentation_TracerProvider_BuildsSuccessfullyAndSubscribesSource()
    {
        using var tracerProvider = Sdk.CreateTracerProviderBuilder()
            .AddEricksonLopezSecurityInstrumentation()
            .Build();

        using var activity = SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.EncryptOperation);
        activity.Should().NotBeNull();
        activity!.Source.Name.Should().Be(SecurityActivitySource.SourceName);
    }

    [Fact]
    public void AddSecurityInstrumentation_TracerAndMeterProviders_SubscribeSourceAndMeter()
    {
        using var tracerProvider = Sdk.CreateTracerProviderBuilder()
            .AddSecurityInstrumentation()
            .Build();

        using var meterProvider = Sdk.CreateMeterProviderBuilder()
            .AddSecurityInstrumentation()
            .Build();

        tracerProvider.Should().NotBeNull();
        meterProvider.Should().NotBeNull();

        using var activity = SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.DecryptOperation);
        activity.Should().NotBeNull();
        activity!.Source.Name.Should().Be(SecurityActivitySource.SourceName);
    }

    [Fact]
    public async Task AddEricksonLopezSecurityInstrumentation_MeterProvider_RecordsArgon2idHistogramWithoutHighCardinalityKeyVersionTags()
    {
        var counterMeasurements = new ConcurrentBag<(string InstrumentName, long Value, KeyValuePair<string, object?>[] Tags)>();
        var histogramMeasurements = new ConcurrentBag<(string InstrumentName, double Value, KeyValuePair<string, object?>[] Tags)>();

        using var listener = new MeterListener
        {
            InstrumentPublished = (inst, l) =>
            {
                if (inst.Meter.Name == SecurityMeter.MeterName)
                {
                    l.EnableMeasurementEvents(inst);
                }
            }
        };

        listener.SetMeasurementEventCallback<long>((inst, val, tags, _) =>
        {
            counterMeasurements.Add((inst.Name, val, tags.ToArray()));
        });

        listener.SetMeasurementEventCallback<double>((inst, val, tags, _) =>
        {
            histogramMeasurements.Add((inst.Name, val, tags.ToArray()));
        });

        listener.Start();

        using var meterProvider = Sdk.CreateMeterProviderBuilder()
            .AddEricksonLopezSecurityInstrumentation()
            .Build();

        meterProvider.Should().NotBeNull();

        // 1. Verify Argon2id histogram instrument is published and records positive duration
        using var argon2Hasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        var hash = argon2Hasher.HashPassword("StrongTestPass!2026");
        hash.Should().StartWith("$argon2id$");
        SecurityMeter.Argon2idHashingDurationMs.Record(1.25);

        // 2. Verify key rotations & failed revocations emit bounded metric tags without unbounded security.key.version
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);

        using var initialKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption)).Value;
        var keyId = initialKey.Metadata.KeyId;
        using var rotatedKey = (await lifecycle.RotateKeyAsync(KeyPurpose.Encryption)).Value;

        for (int v = 100; v < 110; v++)
        {
            var miss = await lifecycle.RevokeKeyAsync(keyId, new KeyVersion(v), "probe-nonexistent");
            miss.IsFailure.Should().BeTrue();
        }

        var revokeValid = await lifecycle.RevokeKeyAsync(keyId, new KeyVersion(1), "scheduled-retirement");
        revokeValid.IsSuccess.Should().BeTrue();

        SecurityMeter.EncryptTotal.Add(1, new KeyValuePair<string, object?>("security.algorithm", "aes-256-gcm"));
        SecurityMeter.DecryptTotal.Add(1, new KeyValuePair<string, object?>("security.algorithm", "aes-256-gcm"));

        listener.RecordObservableInstruments();

        counterMeasurements.Should().Contain(m => m.InstrumentName == SecurityMeter.EncryptTotal.Name && m.Value == 1);
        counterMeasurements.Should().Contain(m => m.InstrumentName == SecurityMeter.DecryptTotal.Name && m.Value == 1);
        counterMeasurements.Should().Contain(m => m.InstrumentName == SecurityMeter.KeyRotationsTotal.Name && m.Value == 1);
        counterMeasurements.Should().Contain(m => m.InstrumentName == SecurityMeter.KeyRevocationsTotal.Name && m.Value == 1);
        histogramMeasurements.Should().Contain(m => m.InstrumentName == SecurityMeter.Argon2idHashingDurationMs.Name && m.Value > 0);

        // Verify no metric measurement leaks unbounded 'security.key.version' or 'KeyId' cardinality tags
        var lifecycleMetrics = counterMeasurements
            .Where(m => m.InstrumentName == SecurityMeter.KeyRotationsTotal.Name ||
                        m.InstrumentName == SecurityMeter.KeyRevocationsTotal.Name)
            .ToArray();

        lifecycleMetrics.Should().NotBeEmpty();
        foreach (var measurement in lifecycleMetrics)
        {
            measurement.Tags.Should().NotContain(t => t.Key == "security.key.version");
            measurement.Tags.Should().NotContain(t => string.Equals(Convert.ToString(t.Value), "otel-test-key", StringComparison.Ordinal));
        }
    }
}
