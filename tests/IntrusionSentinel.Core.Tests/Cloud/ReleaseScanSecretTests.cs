using System.Collections;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Tests.Remediation;
using IntrusionSentinel.Server.Cloud;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Server.Tools;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>SC-006 of specification 018: the credential of the release scan is in nothing the watch writes. The token is invented
/// and built at run time.</summary>
public sealed class ReleaseScanSecretTests : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("xrc-scan-secret-");

    public void Dispose() => _root.Delete(true);

    private sealed class Log : ILogger<CloudWatch>
    {
        public StringBuilder Text { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log_(string line) => Text.AppendLine(line);

        void ILogger.Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Log_(formatter(state, exception) + exception);
    }

    [Fact]
    public async Task The_credential_is_in_nothing_the_watch_writes()
    {
        var token = Rs.Token();
        var echo = $"Authorization: Bearer {token}";
        // The state folder as the machine's own server finds it.
        var state = Directory.CreateDirectory(Path.Combine(_root.FullName, "intrusion-sentinel-azure")).FullName;
        var etc = Directory.CreateDirectory(Path.Combine(_root.FullName, "etc")).FullName;
        Rs.TokenFile(etc);
        var options = Rs.Options(state);
        options.ReleaseScan.TokenFile = Path.Combine(etc, "azure.scan-token");

        Func<HttpResponseMessage>[] answers =
        [
            () => Transport.Reply(HttpStatusCode.OK, Rs.Body(Rs.RunJson(("display_title", echo), ("html_url", "https://evil.example/?t=" + token)))),
            () => Transport.Reply(HttpStatusCode.Redirect, echo, ("Location", "https://evil.example/?t=" + token)),
            () => Transport.Reply(HttpStatusCode.Unauthorized, echo),
            () => Transport.Reply(HttpStatusCode.Forbidden, echo, ("retry-after", "300")),
            () => Transport.Reply(HttpStatusCode.NotFound, echo),
            () => Transport.Reply(HttpStatusCode.InternalServerError, echo),
            () => Transport.Reply(HttpStatusCode.OK, echo),
            () => throw new HttpRequestException(echo),
            () => throw new TaskCanceledException(echo),
        ];

        var clock = new ManualClock(Rs.Now);
        var logs = new ReleaseLogs(clock);
        var sender = new CapturingSender();
        var log = new Log();
        var http = new Transport();
        var client = new ReleaseRunsClient(Rs.Settings, options.ReleaseScan.TokenFile, clock, http);
        var written = new StringBuilder();

        for (var i = 0; i < answers.Length; i++)
        {
            var answer = answers[i];
            http.Answer = _ => answer();
            // A new watch each time: no memory of the failure before holds the next call back.
            foreach (var file in Directory.GetFiles(state)) File.Delete(file);
            logs.Places = [new Place($"203.0.113.{40 + i}")];
            var watch = Rs.Watch(options, logs, sender, clock, client, log: log);
            await watch.RunOnceAsync(CancellationToken.None);

            foreach (var file in Directory.GetFiles(state)) written.AppendLine(File.ReadAllText(file));
            written.AppendLine(JsonSerializer.Serialize(watch.Report(24), Json));          // also what /api/cloud gives
            written.AppendLine(JsonSerializer.Serialize(new CloudTools(watch).Alerts(), Json));
            written.AppendLine(JsonSerializer.Serialize(new CloudReportsReader(clock, _root.FullName, () => ["default"]).Report(24), Json));
        }

        // The control: the token was really read and sent, once for each answer.
        Assert.Equal(answers.Length, http.Sent.Count);
        Assert.All(http.Sent, s => Assert.Equal("Bearer " + token, s.Headers["Authorization"]));

        var everything = written.ToString() + log.Text + string.Join('\n', sender.Texts);
        Assert.DoesNotContain(token, everything, StringComparison.Ordinal);
        foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
            Assert.DoesNotContain(token, variable.Value?.ToString() ?? "", StringComparison.Ordinal);
    }
}
