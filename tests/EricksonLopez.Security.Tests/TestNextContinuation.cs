// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System.Threading.Tasks;
using EricksonLopez.Mediator;
using EricksonLopez.Result;

public readonly struct TestNextContinuation : INext<Result>
{
    public ValueTask<Result> InvokeAsync() => ValueTask.FromResult(Result.Success());
}
