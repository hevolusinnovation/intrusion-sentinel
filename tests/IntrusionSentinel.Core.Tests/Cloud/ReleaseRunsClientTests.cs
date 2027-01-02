using System.Net;
using System.Text.Json;
using IntrusionSentinel.Core.Tests.Remediation;
using IntrusionSentinel.Server.Cloud;
using IntrusionSentinel.Server.Perimeter;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The client of the code-hosting service over a handler that records: no network (specification 018,
/// <c>contracts/code-host-call.md</c>). The bodies are from memory: see the note on <see cref="Rs"/>.</summary>
public sealed class ReleaseRunsClientTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-scan-client-");
    private readonly Transport _http = new();
    private readonly ManualClock _clock = new(Rs.Now);

    public void Dispose() => _dir.Delete(true);

    private Task<Core.Cloud.RunsAnswer> List(string? tokenFile = null) =>
        new ReleaseRunsClient(Rs.Settings, tokenFile ?? Rs.TokenFile(_dir.FullName), _clock, _http).ListAsync(Rs.At("07:17:30"), CancellationToken.None);

    private async Task<Core.Cloud.RunsAnswer> List(HttpStatusCode status, string body = "{}", params (string Name, string Value)[] headers)
    {
        _http.Answer = _ => Transport.Reply(status, body, headers);
        return await List();
    }

    [Fact]
    public async Task The_request_is_the_one_of_the_contract()
    {
        var answer = await List();

        Assert.Null(answer.Failure);
        Assert.Equal(9100200300, Assert.Single(answer.Runs).Id);
        var sent = Assert.Single(_http.Sent);
        Assert.Equal((HttpMethod.Get, false), (sent.Method, sent.HasBody));
        Assert.Equal("https://api.github.com/repos/example-org/shop-web/actions/workflows/release-scan.yml/runs?per_page=50&created=%3E%3D2027-01-01T07%3A17%3A30Z",
            sent.Uri.AbsoluteUri);
        Assert.Equal(["Accept", "Authorization", "User-Agent", "X-GitHub-Api-Version"], sent.Headers.Keys.Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal("Bearer " + Rs.Token(), sent.Headers["Authorization"]);
        Assert.Equal("application/vnd.github+json", sent.Headers["Accept"]);
        Assert.Equal("2022-11-28", sent.Headers["X-GitHub-Api-Version"]);
        Assert.Equal("intrusion-sentinel", sent.Headers["User-Agent"]);
    }

    [Fact]
    public async Task A_good_status_with_a_body_that_does_not_read_is_a_bad_answer() =>
        Assert.Equal("bad-answer", (await List(HttpStatusCode.OK, "<html>")).Failure);

    [Fact]
    public async Task A_full_page_of_runs_is_a_bad_answer() =>
        Assert.Equal("bad-answer", (await List(HttpStatusCode.OK, Rs.Body([.. Enumerable.Range(1, 50).Select(i => Rs.RunJson(("id", (long)i)))]))).Failure);

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task A_redirect_is_not_followed_and_the_token_is_sent_once(int status)
    {
        foreach (var location in new[] { "https://evil.example/runs", "https://api.github.com/repositories/1/actions/runs" })
        {
            _http.Sent.Clear();
            var answer = await List((HttpStatusCode)status, "", ("Location", location));

            Assert.Equal("redirect", answer.Failure);
            Assert.Equal("api.github.com", Assert.Single(_http.Sent).Uri.Host);
        }
    }

    [Fact]
    public void The_client_s_own_transport_follows_no_redirect_and_checks_certificates()
    {
        var transport = Assert.IsType<SocketsHttpHandler>(ReleaseRunsClient.CreateTransport());

        Assert.False(transport.AllowAutoRedirect);
        Assert.Null(transport.SslOptions.RemoteCertificateValidationCallback);
        Assert.Equal(TimeSpan.FromSeconds(3), transport.ConnectTimeout);
    }

    [Theory]
    [InlineData("http://api.github.com/repos/example-org/shop-web")]
    [InlineData("https://api.github.com:8443/repos/example-org/shop-web")]
    [InlineData("https://user@api.github.com/repos/example-org/shop-web")]
    [InlineData("https://github.com/example-org/shop-web")]
    [InlineData("https://api.github.com.attacker.example/repos")]
    [InlineData("https://evil-api.github.com/repos")]
    [InlineData("https://198.51.100.9/repos")]
    public async Task The_handler_refuses_every_other_host_in_every_mode(string address)
    {
        using var invoker = new HttpMessageInvoker(new ReleaseRunsHandler(_http));

        await Assert.ThrowsAnyAsync<HttpRequestException>(() => invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, address), CancellationToken.None));

        Assert.Empty(_http.Sent);
    }

    [Fact]
    public async Task The_handler_lets_the_one_host_through()
    {
        using var invoker = new HttpMessageInvoker(new ReleaseRunsHandler(_http));

        using var response = await invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/repos/example-org/shop-web"), CancellationToken.None);

        Assert.Single(_http.Sent);
    }

    [Fact]
    public async Task A_refused_credential_is_said()
    {
        Assert.Equal("refused", (await List(HttpStatusCode.Unauthorized)).Failure);
        Assert.Equal("refused", (await List(HttpStatusCode.Forbidden)).Failure);
    }

    [Fact]
    public async Task A_repository_or_a_workflow_that_is_not_there_is_not_found() =>
        Assert.Equal("not-found", (await List(HttpStatusCode.NotFound)).Failure);

    [Theory]
    [InlineData(403, "x-ratelimit-remaining", "0", 5, 60)]
    [InlineData(429, "x-ratelimit-remaining", "0", 5, 60)]
    [InlineData(403, "retry-after", "600", 10, 10)]
    [InlineData(429, "retry-after", "600", 10, 10)]
    [InlineData(429, "retry-after", "10", 5, 5)]
    [InlineData(429, "retry-after", "999999", 5, 60)]
    [InlineData(429, "retry-after", "never", 5, 60)]
    public async Task A_limit_is_read_from_the_status_and_the_headers(int status, string header, string value, int atLeast, int atMost)
    {
        var answer = await List((HttpStatusCode)status, "{}", (header, value));

        Assert.Equal("rate-limited", answer.Failure);
        // No time named is the same as the least: the watch waits five minutes after any failure.
        if (answer.RetryAt is { } retry) Assert.InRange(retry, Rs.Now.AddMinutes(atLeast), Rs.Now.AddMinutes(atMost));
        else Assert.Equal(5, atLeast);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(502)]
    [InlineData(503)]
    public async Task A_server_error_is_not_checked(int status)
    {
        var answer = await List((HttpStatusCode)status);

        Assert.Equal("server-error", answer.Failure);
        Assert.Empty(answer.Runs);
    }

    [Theory]
    [InlineData(false, "unreachable")]
    [InlineData(true, "timeout")]
    public async Task Unreachable_is_a_reason_and_not_an_exception(bool late, string reason)
    {
        _http.Answer = _ => throw (late ? new TaskCanceledException("x", new TimeoutException()) : new HttpRequestException("no such name"));

        var answer = await List();

        Assert.Equal(reason, answer.Failure);
        Assert.Empty(answer.Runs);
    }

    [Fact]
    public async Task An_answer_over_the_limit_is_not_read()
    {
        // A good answer, if it were read: only its length is wrong.
        var answer = await List(HttpStatusCode.OK, Rs.Body(Rs.RunJson()) + new string(' ', 2 * 1024 * 1024));

        Assert.Equal("bad-answer", answer.Failure);
        Assert.Empty(answer.Runs);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("empty")]
    [InlineData("two-lines")]
    [InlineData("two-words")]
    [InlineData("folder")]
    [InlineData("link")]
    [InlineData("open-to-all")]
    public async Task A_token_file_that_is_a_link_or_open_to_all_is_no_credential(string kind)
    {
        if (OperatingSystem.IsWindows()) return;
        var path = Path.Combine(_dir.FullName, "azure.scan-token");
        switch (kind)
        {
            case "missing": break;
            case "empty": Rs.TokenFile(_dir.FullName, ""); break;
            case "two-lines": Rs.TokenFile(_dir.FullName, Rs.Token() + "\n" + Rs.Token() + "\n"); break;
            case "two-words": Rs.TokenFile(_dir.FullName, Rs.Token() + " extra\n"); break;
            case "folder": Directory.CreateDirectory(path); break;
            case "link":
                var real = Path.Combine(_dir.FullName, "real");
                File.Move(Rs.TokenFile(_dir.FullName), real);
                File.CreateSymbolicLink(path, real);
                break;
            case "open-to-all":
                File.SetUnixFileMode(Rs.TokenFile(_dir.FullName), UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
                break;
        }

        var answer = await List(path);

        Assert.Equal("no-credential", answer.Failure);
        Assert.Empty(_http.Sent);
    }

    [Theory]
    [InlineData(false, 0, "azure-only")]
    [InlineData(true, 1, null)]
    public async Task In_the_azure_only_mode_the_client_itself_sends_only_with_a_persons_allowance(bool allowed, int requests, string? failure)
    {
        var perimeter = new PerimeterOptions { AzureOnly = true, AllowReleaseScan = allowed };
        var client = new ReleaseRunsClient(Rs.Settings, Rs.TokenFile(_dir.FullName), _clock, _http, perimeter);

        var answer = await client.ListAsync(Rs.At("07:17:30"), CancellationToken.None);

        Assert.Equal(failure, answer.Failure);
        Assert.Equal(requests, _http.Sent.Count);
    }

    [Fact]
    public async Task The_credential_is_read_at_each_call()
    {
        var path = Rs.TokenFile(_dir.FullName);
        var client = new ReleaseRunsClient(Rs.Settings, path, _clock, _http);
        await client.ListAsync(Rs.At("07:17:30"), CancellationToken.None);
        File.Delete(path);

        var answer = await client.ListAsync(Rs.At("07:17:30"), CancellationToken.None);

        Assert.Equal("no-credential", answer.Failure);
        Assert.Single(_http.Sent);
    }

    [Theory]
    [InlineData("throws")]
    [InlineData("403")]
    [InlineData("500")]
    [InlineData("bad-body")]
    public async Task An_error_never_repeats_a_header_or_an_exception_text(string kind)
    {
        var echo = $"EXCEPTION-CANARY Authorization: Bearer {Rs.Token()}";
        _http.Answer = _ => kind switch
        {
            "throws" => throw new HttpRequestException(echo),
            "403" => Transport.Reply(HttpStatusCode.Forbidden, echo, ("X-Echo", echo)),
            "500" => Transport.Reply(HttpStatusCode.InternalServerError, echo, ("X-Echo", echo)),
            _ => Transport.Reply(HttpStatusCode.OK, echo),
        };

        var answer = await List();

        Assert.NotNull(answer.Failure);
        var said = JsonSerializer.Serialize(answer);
        Assert.DoesNotContain("CANARY", said, StringComparison.Ordinal);
        Assert.DoesNotContain(Rs.Token(), said, StringComparison.Ordinal);
        Assert.Contains(answer.Failure, new[] { "unreachable", "refused", "server-error", "bad-answer" });
    }
}
