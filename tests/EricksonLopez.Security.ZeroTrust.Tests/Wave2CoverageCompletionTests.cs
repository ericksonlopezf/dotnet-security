// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.Tests;

using System;
using System.Collections.Generic;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    [Theory]
    [InlineData(AbacCombiningAlgorithm.DenyOverrides)]
    [InlineData(AbacCombiningAlgorithm.PermitOverrides)]
    [InlineData(AbacCombiningAlgorithm.FirstApplicable)]
    public void Evaluate_CorruptedPolicyWithNullRuleElement_FailsClosedToDeny(AbacCombiningAlgorithm algorithm)
    {
        var policy = new AbacPolicy(
            "CorruptedPolicy",
            [AbacRule.PermitIf("InitialRule", _ => false)],
            algorithm);

        var rulesField = typeof(AbacPolicy).GetField(
            "<Rules>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic);
        rulesField.Should().NotBeNull();

        IReadOnlyList<AbacRule> corruptedRules = [null!];
        rulesField!.SetValue(policy, corruptedRules);

        var context = new AbacContext();

        var policyDecision = AbacPolicyEngine.EvaluatePolicy(context, policy);
        policyDecision.Status.Should().Be(AbacDecisionStatus.Indeterminate);
        policyDecision.Reason.Should().Be("Null rule encountered.");

        var engineDecision = AbacPolicyEngine.Instance.Evaluate(context, [policy]);
        engineDecision.Status.Should().Be(AbacDecisionStatus.Deny);
        engineDecision.IsPermitted.Should().BeFalse();
        engineDecision.PolicyId.Should().Be("CorruptedPolicy");
        engineDecision.Reason.Should().Contain("Null rule encountered.");
    }

    [Fact]
    public void Evaluate_PermitOverrides_MultipleThrowingRules_PreservesFirstIndeterminateReasonAndFailsClosed()
    {
        var firstThrowing = new AbacRule("Rule1", AbacEffect.Deny, _ => throw new InvalidOperationException("First failure"));
        var secondThrowing = new AbacRule("Rule2", AbacEffect.Deny, _ => throw new InvalidOperationException("Second failure"));
        var policy = new AbacPolicy("MultiThrowPermitOverrides", [firstThrowing, secondThrowing], AbacCombiningAlgorithm.PermitOverrides);

        var decision = AbacPolicyEngine.Instance.Evaluate(new AbacContext(), [policy]);
        decision.Status.Should().Be(AbacDecisionStatus.Deny);
        decision.Reason.Should().Contain("First failure");
    }
}
