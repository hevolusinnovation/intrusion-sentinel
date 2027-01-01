using IntrusionSentinel.Core.Cloud;
using Scans = IntrusionSentinel.Core.Cloud.ReleaseScan;

namespace IntrusionSentinel.Server.Cloud;

/// <summary><c>Azure</c>: the settings of <c>Server:Mode=azure</c>. None of them is a secret: the credential of the release-scan
/// check is in a file of its own, and only its path is here.</summary>
public sealed class AzureOptions
{
    public const string SectionName = "Azure";
    public const string ManagedIdentity = "managed-identity";
    public const string EnvironmentCredential = "environment";
    public const string AzureCli = "azure-cli";

    /// <summary>The Log Analytics workspace's id (a GUID), from its overview page.</summary>
    public string? WorkspaceId { get; set; }

    /// <summary>The name in the messages and answers.</summary>
    public string Name { get; set; } = "Azure";

    /// <summary><c>managed-identity</c> (default, no secret); <c>environment</c> (AZURE_TENANT_ID, AZURE_CLIENT_ID and a certificate
    /// or secret, for a machine outside Azure); <c>azure-cli</c> (the person signed in with az, to try it out).</summary>
    public string Credential { get; set; } = ManagedIdentity;

    /// <summary>Of a user-assigned identity; empty for the system-assigned one.</summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>Empty: all of them.</summary>
    public List<string> Sources { get; set; } = [];

    public int IntervalSeconds { get; set; } = 60;
    public int SilentMinutes { get; set; } = 120;
    public List<string> ApprovedHosts { get; set; } = [];
    public List<string> ApprovedDatabases { get; set; } = [];
    public List<string> ChangeOperations { get; set; } = [];
    public int ChangesPerHour { get; set; } = 20;
    public List<string> DefenderSeverities { get; set; } = [];
    public int WafBlockedRequests { get; set; } = 20;
    public DateTimeOffset? SqlKnownUntil { get; set; }

    /// <summary>Refused logins to one database server in an hour, above which it is reported.</summary>
    public int SqlRefusedLogins { get; set; } = 10;

    /// <summary>Requests refused (401, 403) to one place in an hour, above which it is reported, when they were on at least
    /// <see cref="RefusedPaths"/> different addresses of the application.</summary>
    public int RefusedRequests { get; set; } = 20;

    public int RefusedPaths { get; set; } = 5;

    /// <summary>Places that are yours (the office, a test): an address, or "country / city" as a signal wrote it. Their refused
    /// requests are not reported as exploring.</summary>
    public List<string> KnownPlaces { get; set; } = [];

    /// <summary>Where your own database logins come from: exact addresses, or networks no wider than /16 (IPv4) or /48 (IPv6).
    /// A login from one of them is not reported as a new origin; it stays in the report. Set with <c>azure origins add</c>.</summary>
    public List<string> KnownSqlOrigins { get; set; } = [];

    /// <summary>The Azure regions of the application, for the lines on the page's map: <c>region</c>, or <c>region:component,component</c>.
    /// Set with <c>azure regions set</c>. Everyone who sees the map sees the regions, never the components.</summary>
    public List<string> Regions { get; set; } = [];

    /// <summary>One that cannot be read is left out here; Validate stops the start on it, with its number.</summary>
    public IReadOnlyList<CloudRegion> AppRegions => Regions.Select(r => CloudRegions.TryParse(r, out var region, out _) ? region : null).OfType<CloudRegion>().ToList();

    /// <summary>Rules switched off by name, of <see cref="CloudRules.CanBeSwitchedOff"/>.</summary>
    public List<string> DisabledRules { get; set; } = [];
    public string? StatePath { get; set; }

    /// <summary>The release-scan check (specification 018). With none of its lines it is off, and nobody is called.</summary>
    public ReleaseScanOptions ReleaseScan { get; set; } = new();

    public TimeSpan Interval => TimeSpan.FromSeconds(Math.Clamp(IntervalSeconds, 30, 3600));
    public TimeSpan SilentAfter => TimeSpan.FromMinutes(Math.Max(30, SilentMinutes));

    public CloudLimits Limits => new(SilentAfter, Interval * 3 > TimeSpan.FromMinutes(15) ? Interval * 3 : TimeSpan.FromMinutes(15));

    /// <summary>The rules that do not run with these settings.</summary>
    public IReadOnlyList<string> RulesOff
    {
        get
        {
            var on = ActiveSources;
            var app = on.Contains(CloudSources.AppInsights);
            var off = new List<string>();
            if (!app) off.AddRange([CloudRules.UnapprovedHost, CloudRules.InternalAddress, CloudRules.InsecureCall]);
            if (!app || Policy.ApprovedDatabases.Count == 0) off.Add(CloudRules.UnapprovedDatabase);
            if (!app || Policy.ChangeOperations.Count == 0) off.Add(CloudRules.ConfigurationBurst);
            if (!on.Contains(CloudSources.Defender)) off.Add(CloudRules.DefenderAlert);
            if (!on.Contains(CloudSources.SqlAudit)) off.Add(CloudRules.NewSqlLogin);
            if (!on.Contains(CloudSources.Waf)) off.Add(CloudRules.WafSqlInjection);
            if (!on.Contains(CloudSources.SqlAudit) || !Policy.Runs(CloudRules.RefusedSqlLogins)) off.Add(CloudRules.RefusedSqlLogins);
            if (!app || !Policy.Runs(CloudRules.ExploringRequests)) off.Add(CloudRules.ExploringRequests);
            if (!app || !Policy.Runs(CloudRules.RequestSqlInjection)) off.Add(CloudRules.RequestSqlInjection);
            return off;
        }
    }

    public IReadOnlyList<string> ActiveSources => Sources.Count == 0
        ? CloudSources.All
        : CloudSources.All.Where(s => Sources.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

    /// <summary>The sources a person left out: not expected in this workspace, so not read and not watched there.</summary>
    public IReadOnlyList<string> SourcesOff => CloudSources.All.Except(ActiveSources, StringComparer.Ordinal).ToList();

    public CloudPolicy Policy => new(Names(ApprovedHosts), Names(ApprovedDatabases), ChangeOperations.Select(o => o.Trim()).Where(o => o.Length > 0).ToList(),
        Math.Max(1, ChangesPerHour), DefenderSeverities.Count == 0 ? ["High"] : DefenderSeverities.Select(s => s.Trim()).ToList(), Math.Max(1, WafBlockedRequests), SqlKnownUntil)
    {
        SqlRefusedLogins = Math.Max(1, SqlRefusedLogins),
        RefusedRequests = Math.Max(1, RefusedRequests),
        RefusedPaths = Math.Max(1, RefusedPaths),
        // As a signal writes a place, and also as a message does, with its dots in brackets.
        KnownPlaces = KnownPlaces.Select(p => string.Join(' ', p.Replace("[.]", ".", StringComparison.Ordinal).Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant()).Where(p => p.Length > 0).Distinct(StringComparer.Ordinal).ToList(),
        SwitchedOff = DisabledRules.Select(r => r.Trim()).Where(r => r.Length > 0).ToList(),
        // One that cannot be read approves nothing here; Validate stops the start on it, with its number.
        KnownSqlOrigins = KnownSqlOrigins.Select(o => SqlOrigins.TryParse(o, out var origin, out _) ? origin : null).OfType<SqlOrigin>()
            .GroupBy(o => o.Text, StringComparer.Ordinal).Select(g => g.First()).ToList(),
        // Settings that do not fit turn nothing on here; Validate stops the start on them, by their name.
        ReleaseScan = ReleaseScan.Settings(out _),
    };

    /// <summary>Stops the start, with the setting's name. <paramref name="forCheck"/>: the list of approved hosts may still be empty.</summary>
    public void Validate(bool forCheck = false)
    {
        if (!Guid.TryParse(WorkspaceId, out _)) throw new InvalidOperationException("Azure:WorkspaceId is not set, or is not the workspace's id (a GUID).");
        if (Credential is not (ManagedIdentity or EnvironmentCredential or AzureCli))
            throw new InvalidOperationException($"Azure:Credential is not valid: expected {ManagedIdentity}, {EnvironmentCredential} or {AzureCli}.");
        if (Sources.FirstOrDefault(s => !CloudSources.All.Contains(s, StringComparer.OrdinalIgnoreCase)) is { } unknown)
            throw new InvalidOperationException($"Azure:Sources: '{unknown}' is not one of {string.Join(", ", CloudSources.All)}.");
        if (DefenderSeverities.FirstOrDefault(s => !Severities.Contains(s.Trim(), StringComparer.OrdinalIgnoreCase)) is { } level)
            throw new InvalidOperationException($"Azure:DefenderSeverities: '{level}' is not one of {string.Join(", ", Severities)}.");
        if (DisabledRules.FirstOrDefault(r => r.Trim().Length > 0 && !CloudRules.CanBeSwitchedOff.Contains(r.Trim(), StringComparer.Ordinal)) is { } rule)
            throw new InvalidOperationException($"Azure:DisabledRules: '{rule}' is not one of {string.Join(", ", CloudRules.CanBeSwitchedOff)}. The other rules stop with their source (Azure:Sources) or their list.");
        foreach (var host in ApprovedHosts.Concat(ApprovedDatabases))
            if (Uri.CheckHostName(host.Trim().Trim('[', ']')) == UriHostNameType.Unknown || host.Contains('*'))
                throw new InvalidOperationException($"Azure:ApprovedHosts / ApprovedDatabases: '{host}' is not an exact host name. No wildcard, scheme, port or path: a pattern would also approve an attacker's resource in Azure.");
        // The value is not repeated: it is what a person typed, and the number finds it in the file.
        for (var i = 0; i < KnownSqlOrigins.Count; i++)
            if (KnownSqlOrigins[i].Trim().Length > 0 && !SqlOrigins.TryParse(KnownSqlOrigins[i], out _, out var problem))
                throw new InvalidOperationException($"Azure:KnownSqlOrigins:{i}: {problem}.");
        for (var i = 0; i < Regions.Count; i++)
            if (Regions[i].Trim().Length > 0 && !CloudRegions.TryParse(Regions[i], out _, out var problem))
                throw new InvalidOperationException($"Azure:Regions:{i}: {problem}.");
        if (CloudRegions.Problem(AppRegions) is { } regions) throw new InvalidOperationException($"Azure:Regions: {regions}.");
        // The same for the release-scan check: the setting's name and number, never what was typed.
        ReleaseScan.Settings(out var wrong);
        if (wrong is not null) throw new InvalidOperationException($"Azure:ReleaseScan:{wrong.Name} {wrong.Text}.");
        if (!forCheck && ActiveSources.Contains(CloudSources.AppInsights) && Policy.ApprovedHosts.Count == 0)
            throw new InvalidOperationException("Azure:ApprovedHosts is empty: every call would be an alert. Run 'azure check' to see the hosts the application calls, or leave app-insights out of Azure:Sources.");
    }

    private static readonly string[] Severities = ["High", "Medium", "Low", "Informational"];

    private static List<string> Names(IEnumerable<string> hosts) =>
        hosts.Select(h => h.Trim().Trim('[', ']').ToLowerInvariant()).Where(h => h.Length > 0).Distinct(StringComparer.Ordinal).ToList();
}

/// <summary>
/// <c>Azure:ReleaseScan</c>: which workflow of which repository scans the application after a release, and which application
/// it is (specification 018). A person writes these on the machine; no MCP tool, key or page does, and none reads them.
/// With <see cref="Repository"/>, <see cref="Workflow"/> and one of <see cref="Targets"/> the check is on. None of them is a
/// secret: the credential is one line in the file <see cref="TokenFile"/> names, read at each call and never put here.
/// </summary>
public sealed class ReleaseScanOptions
{
    /// <summary><c>owner/name</c>, as the code-hosting service writes it.</summary>
    public string? Repository { get; set; }

    /// <summary>The file name of the workflow, such as <c>release-scan.yml</c>.</summary>
    public string? Workflow { get; set; }

    /// <summary>The exact host names of the application the workflow scans, 1 to 5.</summary>
    public List<string> Targets { get; set; } = [];

    /// <summary>The events that count. None: a push. The events of a pull request are refused.</summary>
    public List<string> Events { get; set; } = [];

    /// <summary>The branches that count. None: <c>main</c>.</summary>
    public List<string> Branches { get; set; } = [];

    /// <summary>The path of the credential's file. It never reaches the Core.</summary>
    public string? TokenFile { get; set; }

    /// <summary>Whether a person wrote any of the lines: then all those the check needs must be there and fit.</summary>
    public bool Any => !string.IsNullOrWhiteSpace(Repository) || !string.IsNullOrWhiteSpace(Workflow) || !string.IsNullOrWhiteSpace(TokenFile)
        || Targets.Count > 0 || Events.Count > 0 || Branches.Count > 0;

    /// <summary>The settings for the Core, or null: the check is off, or a setting does not fit its rule, and then
    /// <paramref name="problem"/> says which.</summary>
    public ReleaseScanSettings? Settings(out ScanSettingProblem? problem)
    {
        problem = null;
        if (!Any) return null;
        problem = Scans.Read(Repository, Workflow, Targets, Events, Branches, out var settings);
        return settings;
    }
}
