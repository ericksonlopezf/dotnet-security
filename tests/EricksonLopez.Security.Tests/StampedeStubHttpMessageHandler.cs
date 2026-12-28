// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public sealed class StampedeStubHttpMessageHandler : HttpMessageHandler
{
    private readonly string _validToken;

    public StampedeStubHttpMessageHandler(string validToken)
    {
        _validToken = validToken;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var bearer = request.Headers.Authorization?.Parameter;
        var status = string.Equals(bearer, _validToken, StringComparison.Ordinal)
            ? HttpStatusCode.OK
            : HttpStatusCode.Unauthorized;

        return Task.FromResult(new HttpResponseMessage(status));
    }
}
