// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.KeyManagement;

using Xunit;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class EmpiricalStressSuiteDefinition
{
    public const string Name = "EmpiricalStressSequential";
}
