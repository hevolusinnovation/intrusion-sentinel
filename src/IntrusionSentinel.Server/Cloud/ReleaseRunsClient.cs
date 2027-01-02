using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Perimeter;
using IntrusionSentinel.Server.Perimeter;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>The runs of the organisation's own scan workflow, asked to the code-hosting service (specification 018).</summary>
public interface IReleaseRuns
{
    /// <summary>The runs of the configured workflow created since a time, or why they could not be read. It never throws
    /// for a fault of the service, of the credential or of the answer.</summary>
    Task<RunsAnswer> ListAsync(DateTimeOffset createdSince, CancellationToken ct);
}

/// <summary>
/// The guard of the one fixed host: before anything is sent, every request that is not <c>https</c>, on the default port,
/// with no credentials in the address, to exactly the code-hosting service's API is refused. In every mode, whoever built
/// the address. The refusal names nothing of the address.
/// </summary>
public sealed class ReleaseRunsHandler : DelegatingHandler
{
    public ReleaseRunsHandler(HttpMessageHandler inner) : base(inner) { }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        OutsidePolicy.IsCodeHost(request.RequestUri)
            ? base.SendAsync(request, ct)
            : Task.FromException<HttpResponseMessage>(new HttpRequestException("the release-scan check calls only the code-hosting service's API: nothing was sent"));
}

/// <summary>
/// One <c>GET</c> to one fixed host, and it only reads. No redirect is followed, the call lasts at most
/// <see cref="ReleaseScan.Wait"/>, and an answer longer than <see cref="MaxBytes"/> is not read. The credential is read from
/// its file at each call, sent in one header to that host, and never kept: a file that is a link, is not a regular file,
/// can be read by everyone or holds anything but one token is no credential, and then nothing is sent. Every fault is a
/// reason of the fixed list (<see cref="ReleaseScan.NotCheckedReasons"/>): never an exception's message, the address, a
/// header or the body. Its own client, not the factory's, whose logging handlers write requests.
/// </summary>
public sealed class ReleaseRunsClient : IReleaseRuns
{
    /// <summary>The longest answer read.</summary>
    public const int MaxBytes = 2 * 1024 * 1024;

    private const int MaxToken = 255;
    private const int MinToken = 20;

    private readonly ReleaseScanSettings _settings;
    private readonly string _tokenFile;
    private readonly TimeProvider _clock;
    private readonly PerimeterOptions? _perimeter;
    private readonly HttpClient _http;

    /// <param name="perimeter">The Azure-only mode: with it on and the host not allowed by a person, nothing is sent,
    /// whatever the caller does.</param>
    public ReleaseRunsClient(ReleaseScanSettings settings, string tokenFile, TimeProvider clock, HttpMessageHandler transport, PerimeterOptions? perimeter = null)
    {
        (_settings, _tokenFile, _clock, _perimeter) = (settings, tokenFile, clock, perimeter);
        _http = new HttpClient(new ReleaseRunsHandler(transport), disposeHandler: false) { Timeout = ReleaseScan.Wait };
    }

    /// <summary>The network under the client: no redirect, the platform's certificate checks, a short time to connect, no cookie.</summary>
    public static HttpMessageHandler CreateTransport() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(3),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };

    public async Task<RunsAnswer> ListAsync(DateTimeOffset createdSince, CancellationToken ct)
    {
        try
        {
            if (_perimeter is { } p && !OutsidePolicy.Allowed(p.AzureOnly, OutsideServices.ReleaseRuns, p.AllowReleaseScan)) return Failed(ReleaseScan.AzureOnly);
            if (ReadToken(_tokenFile) is not { } token) return Failed(ReleaseScan.NoCredential);

            using var request = new HttpRequestMessage(HttpMethod.Get, ReleaseRuns.Address(_settings, createdSince));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");
            request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
            request.Headers.TryAddWithoutValidation("User-Agent", "intrusion-sentinel");

            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var now = _clock.GetUtcNow();
            var status = (int)response.StatusCode;
            if (status == 200) return await ReadAsync(response, ct) is { } text ? ReleaseRuns.Parse(text, _settings, now) : Failed(ReleaseScan.BadAnswer);
            if (status is >= 300 and < 400) return Failed(ReleaseScan.Redirect);
            if (status == 401) return Failed(ReleaseScan.Refused);
            if (status is 403 or 429)
            {
                var limited = status == 429 || Header(response, "retry-after") is not null || Header(response, "x-ratelimit-remaining") == "0";
                return limited ? new RunsAnswer([], ReleaseScan.RateLimited, RetryAt(response, now)) : Failed(ReleaseScan.Refused);
            }
            if (status == 404) return Failed(ReleaseScan.NotFound);
            return Failed(status >= 500 ? ReleaseScan.ServerError : ReleaseScan.BadAnswer);
        }
        // Whoever waits decides what a cancelled call means: here it is only "no answer in time".
        catch (OperationCanceledException) { return Failed(ReleaseScan.Timeout); }
        catch (Exception ex) when (ex is HttpRequestException or IOException) { return Failed(ReleaseScan.Unreachable); }
        // Anything else is a fault of this exchange, and still not an exception for the watch. Its text is not kept.
        catch (Exception) { return Failed(ReleaseScan.BadAnswer); }
    }

    private static RunsAnswer Failed(string reason) => new([], reason);

    // The body, up to the limit and no further; null when it is longer.
    private static async Task<string?> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > MaxBytes) return null;
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxBytes) return null;
            buffer.Write(chunk, 0, read);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault()?.Trim() : null;

    // The time the service named: a whole number of seconds to wait, or the second the limit ends. Believed only between
    // five minutes and an hour: a shorter one is raised, a longer one lowered, and one that is not a number names no time.
    private static DateTimeOffset? RetryAt(HttpResponseMessage response, DateTimeOffset now)
    {
        DateTimeOffset? named = null;
        if (Header(response, "retry-after") is { } after)
        {
            if (long.TryParse(after, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)) named = now + TimeSpan.FromSeconds(Math.Min(seconds, 86400));
        }
        else if (Header(response, "x-ratelimit-reset") is { } reset && long.TryParse(reset, NumberStyles.None, CultureInfo.InvariantCulture, out var at)
                 && at < 253402300800) named = DateTimeOffset.FromUnixTimeSeconds(at);
        if (named is not { } retry) return null;
        var (least, most) = (now + ReleaseScan.AfterFailure, now + ReleaseScan.LongestPause);
        return retry < least ? least : retry > most ? most : retry;
    }

    // One line, one token of letters, digits and underscores, in a regular file that not everyone can read. Read at each
    // call: a rotation needs no restart, and the token is in no field, no environment and no log.
    private static string? ReadToken(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            var info = new FileInfo(path);
            if (!info.Exists || info.LinkTarget is not null || (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0) return null;
            if (info.Length is 0 or > MaxToken + 2) return null;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            // The file that was opened, not the name: what is checked is what is read.
            if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(stream.SafeFileHandle) & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0) return null;
            var bytes = new byte[MaxToken + 3];
            var read = 0;
            while (read < bytes.Length && stream.Read(bytes, read, bytes.Length - read) is > 0 and var n) read += n;
            if (read == bytes.Length) return null;
            var text = Encoding.ASCII.GetString(bytes, 0, read);
            if (text.EndsWith('\n')) text = text[..^1];
            if (text.EndsWith('\r')) text = text[..^1];
            return text.Length is >= MinToken and <= MaxToken && text.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') ? text : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { return null; }
    }
}
