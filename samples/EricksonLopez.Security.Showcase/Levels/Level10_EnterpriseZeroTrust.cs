// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Threading.Tasks;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.OpenTelemetry;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using EricksonLopez.Security.ZeroTrust;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level10_EnterpriseZeroTrust : ILevel
{
    public int LevelNumber => 10;

    public string Title => "Enterprise Zero Trust Architecture & OpenTelemetry";

    Task ILevel.RunAsync()
    {
        Run();
        return Task.CompletedTask;
    }

    public static void Run()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 10: ENTERPRISE ZERO TRUST ARCHITECTURE & OBSERVABILITY");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[1] Zero Trust Dynamic ABAC Authorization Evaluation:");

        var clearanceRule = AbacRule.PermitIf(
            ruleId: "RULE_CLEARANCE_MATCH",
            condition: ctx =>
            {
                var userClearance = ctx.Get<int>(AbacAttributeCategory.Subject, "ClearanceLevel");
                var resourceClassification = ctx.Get<int>(AbacAttributeCategory.Resource, "ClassificationLevel");
                return userClearance >= resourceClassification;
            },
            description: "Subject clearance must be greater than or equal to resource classification level.");

        var mfaRequiredRule = AbacRule.DenyIf(
            ruleId: "RULE_DENY_NON_MFA_ADMIN",
            condition: ctx =>
            {
                var isAdmin = ctx.Get<bool>(AbacAttributeCategory.Subject, "IsAdmin");
                var mfaActive = ctx.Get<bool>(AbacAttributeCategory.Subject, "MfaVerified");
                return isAdmin && !mfaActive;
            },
            description: "Strictly deny administrative access if MFA is not verified.");

        var geoFenceRule = AbacRule.DenyIf(
            ruleId: "RULE_DENY_UNAPPROVED_GEOLOCATION",
            condition: ctx =>
            {
                var country = ctx.Get<string>(AbacAttributeCategory.Environment, "CountryCode");
                return country is "XX" or "SANCTIONED_REGION";
            },
            description: "Deny access originating from restricted or sanctioned geolocations.");

        var enterpriseZeroTrustPolicy = new AbacPolicy(
            policyId: "POLICY_ENTERPRISE_ZERO_TRUST_GATEWAY",
            rules: [geoFenceRule, mfaRequiredRule, clearanceRule],
            combiningAlgorithm: AbacCombiningAlgorithm.DenyOverrides,
            description: "Master Zero Trust Policy with Deny-Overrides resolution.");

        var policyEngine = new AbacPolicyEngine();

        var contextExecutive = new AbacContext()
            .WithSubject("ClearanceLevel", 5)
            .WithSubject("IsAdmin", true)
            .WithSubject("MfaVerified", true)
            .WithResource("ClassificationLevel", 4)
            .WithAction("ExportTopSecretLedger")
            .WithEnvironment("CountryCode", "US");

        var decisionA = policyEngine.Evaluate(contextExecutive, [enterpriseZeroTrustPolicy]);
        Console.WriteLine($"  -> Scenario A (MFA Admin, Clearance L5 -> Resource L4, US): {decisionA.Status} (Permitted={decisionA.IsPermitted})");

        var contextNoMfa = new AbacContext()
            .WithSubject("ClearanceLevel", 5)
            .WithSubject("IsAdmin", true)
            .WithSubject("MfaVerified", false)
            .WithResource("ClassificationLevel", 4)
            .WithAction("ExportTopSecretLedger")
            .WithEnvironment("CountryCode", "US");

        var decisionB = policyEngine.Evaluate(contextNoMfa, [enterpriseZeroTrustPolicy]);
        Console.WriteLine($"  -> Scenario B (Admin without MFA): {decisionB.Status} (Permitted={decisionB.IsPermitted}, Rule={decisionB.RuleId})");

        var contextSanctionedGeo = new AbacContext()
            .WithSubject("ClearanceLevel", 5)
            .WithSubject("IsAdmin", true)
            .WithSubject("MfaVerified", true)
            .WithResource("ClassificationLevel", 4)
            .WithAction("ExportTopSecretLedger")
            .WithEnvironment("CountryCode", "SANCTIONED_REGION");

        var decisionC = policyEngine.Evaluate(contextSanctionedGeo, [enterpriseZeroTrustPolicy]);
        Console.WriteLine($"  -> Scenario C (Sanctioned Location Access): {decisionC.Status} (Permitted={decisionC.IsPermitted}, Rule={decisionC.RuleId})");

        Console.WriteLine("\n[2] OpenTelemetry Cryptographic Distributed Tracing & Metrics:");

        string tagAlgoName = SecurityActivitySource.TagAlgorithm;
        string tagResultName = SecurityActivitySource.TagResult;

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = s => s.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStarted = act => Console.WriteLine($"     [OTEL SPAN START] {act.OperationName} (Id: {act.Id})"),
            ActivityStopped = act =>
            {
                var algorithm = act.GetTagItem(tagAlgoName);
                var result = act.GetTagItem(tagResultName);
                Console.WriteLine($"     [OTEL SPAN STOP]  {act.OperationName} (Duration: {act.Duration.TotalMilliseconds:F2}ms, Algo: {algorithm}, Result: {result})");
            },
        };
        ActivitySource.AddActivityListener(activityListener);

        var otelCfg = ShowcaseConfig.Create(
            ("Tag:AlgoKey", SecurityActivitySource.TagAlgorithm),
            ("Tag:VerKey", SecurityActivitySource.TagKeyVersion),
            ("Tag:ResultKey", SecurityActivitySource.TagResult),
            ("Tag:AlgoVal", "aes-256-gcm"),
            ("Tag:VerVal", "v2"),
            ("Tag:ResultVal", "success"));
        var algoTag = ShowcaseConfig.Get(otelCfg, "Tag:AlgoKey");
        var verTag = ShowcaseConfig.Get(otelCfg, "Tag:VerKey");
        var resTag = ShowcaseConfig.Get(otelCfg, "Tag:ResultKey");

        using (var span = SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.EncryptOperation))
        {
            span?.SetTag(algoTag, ShowcaseConfig.Get(otelCfg, "Tag:AlgoVal"));
            span?.SetTag(verTag, ShowcaseConfig.Get(otelCfg, "Tag:VerVal"));
            span?.SetTag(resTag, ShowcaseConfig.Get(otelCfg, "Tag:ResultVal"));
            SecurityMeter.EncryptTotal.Add(1, new KeyValuePair<string, object?>(algoTag, ShowcaseConfig.Get(otelCfg, "Tag:AlgoVal")));
        }

        Console.WriteLine("\n[3] SecurityOpenTelemetryExtensions — OpenTelemetry Pipeline Integration:");
        TracerProviderBuilder tracerBuilder = new ShowcaseTracerProviderBuilder();
        tracerBuilder.AddEricksonLopezSecurityInstrumentation();
        tracerBuilder.AddSecurityInstrumentation();

        MeterProviderBuilder meterBuilder = new ShowcaseMeterProviderBuilder();
        meterBuilder.AddEricksonLopezSecurityInstrumentation();
        meterBuilder.AddSecurityInstrumentation();

        Console.WriteLine($"  -> Registered ActivitySource '{SecurityActivitySource.SourceName}' and Meter '{SecurityMeter.MeterName}' via both OTel extension signatures.");
        Console.WriteLine($"  -> AbacDecisionStatus Outcomes: {AbacDecisionStatus.Permit}, {AbacDecisionStatus.Deny}, {AbacDecisionStatus.NotApplicable}, {AbacDecisionStatus.Indeterminate}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }

    private sealed class ShowcaseTracerProviderBuilder : TracerProviderBuilder
    {
        public override TracerProviderBuilder AddSource(params string[] names) => this;
        public override TracerProviderBuilder AddLegacySource(string operationName) => this;
        public override TracerProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) where TInstrumentation : class => this;
    }

    private sealed class ShowcaseMeterProviderBuilder : MeterProviderBuilder
    {
        public override MeterProviderBuilder AddMeter(params string[] names) => this;
        public override MeterProviderBuilder AddInstrumentation<TInstrumentation>(Func<TInstrumentation> instrumentationFactory) where TInstrumentation : class => this;
    }
}
