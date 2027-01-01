namespace IntrusionSentinel.Core.Perimeter;

/// <summary>The services outside Microsoft that the toolkit can call, by the name the logs and the notes give them.</summary>
public static class OutsideServices
{
    public const string Telegram = "telegram";
    public const string Rdap = "rdap";
    public const string CrowdsecCti = "crowdsec-cti";
    public const string AbuseIpDb = "abuseipdb";
    public const string GreyNoise = "greynoise";
    public const string SiteLocation = "site-location";
    public const string GeoDownload = "geo-download";
    public const string AbuseReport = "abuse-report";

    /// <summary>The code-hosting service, asked by the watch of Azure whether the organisation's own scan workflow was running
    /// (specification 018). Refused like every other, unless a person allowed that one host (<c>Perimeter:AllowReleaseScan</c>).</summary>
    public const string ReleaseRuns = "release-runs";

    /// <summary>Every one of them: all are refused in the Azure-only mode.</summary>
    public static readonly IReadOnlyList<string> All = [Telegram, Rdap, CrowdsecCti, AbuseIpDb, GreyNoise, SiteLocation, GeoDownload, AbuseReport, ReleaseRuns];
}

/// <summary>
/// The Azure-only mode (<c>Perimeter:AzureOnly</c>): with it on, nothing the toolkit sends leaves Microsoft's services.
/// Two guards. Each caller of an outside service looks at the mode before it calls, and says why it did not. A handler
/// on the HTTP clients that could reach an outside host asks <see cref="IsMicrosoft"/> and refuses any other, so the
/// promise holds even if a caller is forgotten. With the mode off, both say yes to everything.
/// <para>
/// The promise is about services: the server calls none outside Microsoft's. It is not "no packet leaves": a name is still
/// resolved by the machine's resolver, and the guardians a person installs beside the server have their own updates.
/// </para>
/// </summary>
public static class OutsidePolicy
{
    /// <summary>The words every refusal and every note carries, so a person and an agent find the reason.</summary>
    public const string Mode = "azure-only mode";

    /// <summary>The machine's own metadata service: an address local to an Azure virtual machine, never routed outside it.</summary>
    public const string MetadataHost = "169.254.169.254";

    // The names the toolkit itself asks: sign-in and tokens, the logs and the places, the roles, the intelligence.
    private static readonly string[] Hosts =
    [
        "login.microsoftonline.com", "graph.microsoft.com", "management.azure.com", "api.loganalytics.io", "api.loganalytics.azure.com",
    ];

    // Names that a customer's own resource has: a Teams workflow.
    private static readonly string[] Endings = [.. TeamsMessage.HostEndings];

    /// <summary>Whether a call to this outside service may be made.</summary>
    public static bool Allowed(bool azureOnly, string service) => !azureOnly || !OutsideServices.All.Contains(service);

    /// <summary>The same, with the one exception a person can make on the machine: the code-hosting service, by a setting of
    /// its own. It allows that service and no other, and it is not what turns the release-scan check on.</summary>
    public static bool Allowed(bool azureOnly, string service, bool allowReleaseScan) =>
        Allowed(azureOnly, service) || (allowReleaseScan && service == OutsideServices.ReleaseRuns);

    /// <summary>What the mode refuses, for the start-up log and the checks.</summary>
    public static IReadOnlyList<string> Refused(bool azureOnly) => azureOnly ? OutsideServices.All : [];

    /// <summary>What the mode refuses when a person allowed the code-hosting service, or did not.</summary>
    public static IReadOnlyList<string> Refused(bool azureOnly, bool allowReleaseScan) =>
        !azureOnly ? [] : allowReleaseScan ? OutsideServices.All.Where(s => s != OutsideServices.ReleaseRuns).ToList() : OutsideServices.All;

    /// <summary>What a person allowed in the mode, as the checks say it: the service and its one host.</summary>
    public const string AllowedByAPerson = $"Allowed by a person: {OutsideServices.ReleaseRuns} ({Cloud.ReleaseRuns.ApiHost})";

    /// <summary>
    /// Whether an address is the code-hosting service's API, the one host outside Azure the release-scan check calls:
    /// <c>https</c>, the default port, no credentials in it, and exactly that name. Never an ending or a likeness. It is
    /// not one of Microsoft's: <see cref="IsMicrosoft"/> still says no to it.
    /// </summary>
    public static bool IsCodeHost(Uri? uri) =>
        uri is not null && uri.IsAbsoluteUri && uri.UserInfo.Length == 0 && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort
        && uri.HostNameType == UriHostNameType.Dns && string.Equals(uri.IdnHost, Cloud.ReleaseRuns.ApiHost, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether an address is one of Microsoft's that the toolkit uses: <c>https</c>, the default port, no credentials in
    /// it, and a name of the list, compared whole or by its whole ending (never "contains"). The metadata service is the
    /// one exception that is plain <c>http</c>: it has no other form.
    /// </summary>
    public static bool IsMicrosoft(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri || uri.UserInfo.Length > 0) return false;
        if (uri.Scheme == Uri.UriSchemeHttp) return uri.Host == MetadataHost && uri.IsDefaultPort;
        if (uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.HostNameType != UriHostNameType.Dns) return false;
        var host = uri.IdnHost.TrimEnd('.');
        return Hosts.Contains(host, StringComparer.OrdinalIgnoreCase) ||
               Endings.Any(e => host.Length > e.Length && host.EndsWith(e, StringComparison.OrdinalIgnoreCase));
    }
}
