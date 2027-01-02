using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// deploy/azure/setup.sh (specs/007-azure-guided-setup), run against a stand-in for the Azure command line that answers
/// from fixed text and writes down every call. No test calls Azure. The stand-in shows what the script asks and in which
/// order; it cannot show that Azure answers so.
/// </summary>
public sealed class AzureSetupScriptTests : IDisposable
{
    private const string Secret = "https://prod-00.westeurope.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=FakeSignatureForTestsOnly";
    private static readonly string Script = RepoFile("deploy", "azure", "setup.sh");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrc-setup-" + Guid.NewGuid().ToString("N"));

    public AzureSetupScriptTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "bin"));
        Directory.CreateDirectory(Path.Combine(_dir, "work"));
        Directory.CreateDirectory(Path.Combine(_dir, "sent"));
    }

    public void Dispose() => Directory.Delete(_dir, true);

    // The stand-in: every call is written to calls.log, every script sent to the machine is kept in sent/.
    private const string Az = """
        #!/usr/bin/env bash
        log="$STUB_DIR/calls.log"
        printf '%s\n' "$*" >> "$log"
        args="$*"
        file_of() { for a in "$@"; do case "$a" in @*) printf '%s' "${a#@}"; return;; esac; done; }
        case "$args" in
          "account show"*) [[ "$STUB_SIGNED_IN" == 1 ]] || exit 1; printf 'ada@example.com\t11111111-1111-1111-1111-111111111111\n' ;;
          "account list"*) printf 'aaaaaaaa-0000-0000-0000-000000000001\tProduction\naaaaaaaa-0000-0000-0000-000000000002\tSecurity\n' ;;
          "rest --method post"*)
            body="$(cat "$(file_of "$@")")"
            case "$body" in
              # Where the resources are (specification 017): nothing, unless a test asks for them.
              *"project location, name"*) [[ "${STUB_PLACES_FAIL:-}" == 1 ]] && exit 1
                 [[ "$STUB_REGIONS" == 1 ]] || exit 0
                 printf 'italynorth\tapp-shop-prod-01\n'
                 printf 'westeurope\tsql-shop\n'
                 # What a hostile resource could try: a quote, a command, a line break, a location that ends a command.
                 printf 'italynorth\tweb%sshop"x\n' "'"
                 printf 'italynorth\tname$(id)`id`\n'
                 printf 'italynorth\tbroken\nrm -rf /\n'
                 printf 'italy;north\tsemi-shop\n' ;;
              *"=~ 'microsoft.compute/virtualmachines' | project"*) [[ "$STUB_MACHINE" == 1 ]] && printf 'sentinel-01\trg-sentinel\taaaaaaaa-0000-0000-0000-000000000002\nbad name;rm\trg\taaaaaaaa-0000-0000-0000-000000000002\n' ;;
              *operationalinsights*) [[ "$STUB_TWO" == 1 ]] && printf 'law-shop-staging\trg-shop-staging\taaaaaaaa-0000-0000-0000-000000000001\t11112222-89ab-cdef-0123-456789abcdef\t/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-shop-staging/providers/Microsoft.OperationalInsights/workspaces/law-shop-staging\n'
                 printf 'law-shop-prod\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t01234567-89ab-cdef-0123-456789abcdef\t/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-shop-prod/providers/Microsoft.OperationalInsights/workspaces/law-shop-prod\n' ;;
              # The addresses the organisation's resources leave from: none, unless a test asks for them.
              *possibleOutboundIpAddresses*) [[ "$STUB_ORIGINS" == 1 ]] || exit 0
                 printf '198.51.100.7\tnat-shop\tmicrosoft.network/publicipaddresses\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '198.51.100.8\tnat-shop\tmicrosoft.network/publicipaddresses\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # Made just now: a public address somebody put in a subscription the person can read.
                 printf '198.51.100.66\tpip-sandbox\tmicrosoft.network/publicipaddresses\trg-sandbox\taaaaaaaa-0000-0000-0000-000000000001\t2999-01-01T00:00:00Z\n'
                 printf '203.0.113.17\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '203.0.113.18\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # Two apps on the same servers leave from the same address: one address, not two.
                 printf '203.0.113.18\tapp-shop-prod-02\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '2001:db8:1:2::9\tca-shop\tmicrosoft.app/containerapps\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 # What a hostile resource could try: a name in place of an address, a command, a network, shell characters,
                 # and text made of an address's characters that is not one.
                 printf 'evil.example.org\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '$(id)\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '198.51.100.0/24\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf ':::\tbadcolons\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '1:2\tbadshort\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '198.51.100.9\tname$(id)`id`;rm\tmicrosoft.network/publicipaddresses\trg\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              # The other names of a resource (specification 016): a region of a database account, its graph interface, the
              # endpoints of an AI account, and where telemetry is sent. One question fails: the setup goes on.
              *"properties.locations"*) printf 'https://cosmos-shop-westeurope.documents.azure.com:443/\tcosmos-shop\tmicrosoft.documentdb/databaseaccounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *".gremlin.cosmos.azure.com"*) printf 'cosmos-shop.gremlin.cosmos.azure.com\tcosmos-shop\tmicrosoft.documentdb/databaseaccounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *".gremlin.cosmosdb.azure.com"*) exit 1 ;;
              *"properties.endpoints"*) printf 'https://ai-shop.services.ai.azure.com\tai-shop\tmicrosoft.cognitiveservices/accounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *IngestionEndpoint*) printf 'https://westeurope-1.in.applicationinsights.azure.com\tappi-shop\tmicrosoft.insights/components\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '$(id)\tx\tmicrosoft.insights/components\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n' ;;
              *) printf 'app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # What a hostile resource could try: the end of a heredoc, a command, a name with shell characters.
                 printf 'SENTINEL_INVENTORY\nrm -rf /\nevil.example.org\tname$(id)`id`;rm\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n' ;;
            esac ;;
          "rest --method get"*)
            if [[ "$STUB_OWNER" == 1 ]]; then printf '*|\n'; else printf '*|Microsoft.Authorization/*/Delete,Microsoft.Authorization/*/Write,Microsoft.Authorization/elevateAccess/Action\n'; fi ;;
          "group show"*) exit 0 ;;
          # Specification 019: the network card, its subnet and their network security groups. Only reads have an answer.
          # `nsg show` answers one rule a line: priority, direction, access, protocol, sources, destination ports,
          # destinations, source ports, name.
          "network nic show"*) [[ "${STUB_FAIL:-}" == nic ]] && exit 1
            case "$args" in
              *networkSecurityGroup*) [[ -z "${STUB_NIC_NSG-}" ]] || printf '%s\n' "$STUB_NIC_NSG" ;;
            esac
            case "$args" in *subnet*) printf '%s\n' "$STUB_SUBNET" ;; esac ;;
          "network vnet subnet show"*) [[ "${STUB_FAIL:-}" == subnet ]] && exit 1
            [[ -z "${STUB_SUBNET_NSG-}" ]] || printf '%s\n' "$STUB_SUBNET_NSG" ;;
          "network nsg show"*) [[ "${STUB_FAIL:-}" == nsg ]] && exit 1
            case "$args" in *nsg-subnet*) printf '%s\n' "${STUB_SUBNET_RULES-}" ;; *) printf '%s\n' "${STUB_RULES-}" ;; esac ;;
          "vm show"*networkProfile*|"vm show"*networkInterfaces*) printf '%s\n' "$STUB_NIC" ;;
          "vm show"*) case "$args" in *userAssignedIdentities*) printf '33333333-3333-3333-3333-33333333AAAA\t44444444-4444-4444-4444-444444444444\n';; *principalId*) printf '22222222-2222-2222-2222-222222222222\n';; esac ;;
          "role assignment list"*) printf '0\n' ;;
          "role assignment create"*) exit 0 ;;
          "vm run-command invoke"*)
            f="$(file_of "$@")"; n="$(ls "$STUB_DIR/sent" | wc -l | tr -d ' ')"; cp "$f" "$STUB_DIR/sent/$n-$(basename "$f")"
            # Azure's shape: the output, then an empty line before [stderr], whatever the script wrote.
            printf 'Enable succeeded: \n[stdout]\n'
            # Specification 019: these are known by what they run, not by their file's name.
            if grep -q 'page firewall' "$f"; then printf '%s\n' "${STUB_VERDICT-}"
            elif grep -Eq 'xrc-page"? lock azure' "$f"; then printf '%s\n' "${STUB_LOCKED-}"
            elif grep -Eq 'xrc-page"? lock machine' "$f"; then printf '%s\n' "${STUB_UNLOCKED-}"
            elif grep -Eq 'xrc-page"? lock verify' "$f"; then printf '%s\n' "${STUB_VERIFIED-}"
            elif grep -Eq 'page-lock|xrc-page"? lock' "$f"; then printf '%s\n' "${STUB_PAGE-$(printf 'page\tno')}"
            else
            case "$(basename "$f")" in
              state.sh)   if [[ "$STUB_UNREAD" == 1 ]]; then printf '9.9.9\nkey\nwatch\tShop-Prod\tunknown\n'; else printf '9.9.9\nkey\n'; [[ "$STUB_CLIENT" == 1 ]] && printf 'client\t33333333-3333-3333-3333-33333333aaaa\n'; printf 'watch\t-\t01234567-89AB-cdef-0123-456789abcdef\n'; fi ;;
              init.sh)    printf 'written\t/etc/intrusion-sentinel/azure.d/lawshopstaging.env\tnew\thosts=0\n' ;;
              read.sh)    if [[ "$STUB_REFUSED" == 1 ]]; then printf 'REFUSED the workspace refuses the machine%ss identity: it needs the role Log Analytics Data Reader on the workspace.\n' "'"; else printf 'ok      app-insights/hosts: 2 signal(s) in the last day\n'; fi ;;
              propose.sh) printf 'page 1/1 total 3\nyours\tyes\t-\t-\t40\tapp-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\tProduction\t2025-01-01\nnot-placed\tno\t-\t-\t900\tmodels.attacker.example\t-\t-\t-\t-\t-\ninternal\tno\t-\t-\t28\t169.254.169.254\t-\t-\t-\t-\t-\n' ;;
              set.sh)     printf 'approved\t1\twas\t0\n' ;;
              sources.sh) [[ "$STUB_MISSING" == 1 ]] && printf 'MISSING defender: its logs never reached this workspace (%s is not there).\nMISSING sql-audit: its logs never reached this workspace.\nMISSING evil;rm: x\n' "'SecurityAlert'" ;;
              sources-set.sh) printf 'sources\tapp-insights,sql-audit,waf\toff\tdefender\n' ;;
              origins-list.sh) printf '198.51.100.8\n' ;;
              origins-set.sh)  printf 'origins\t4\twas\t1\n' ;;
              regions-list.sh) if [[ -n "${STUB_LISTED:-}" ]]; then printf '%s\n' "$STUB_LISTED"; elif [[ "$STUB_REGIONS_SET" == 1 ]]; then printf 'italynorth:web-old\n'; fi ;;
              regions-propose.sh) [[ "${STUB_PROPOSE:-}" == fail ]] && exit 1
                                  if [[ "${STUB_PROPOSE:-}" == silent ]]; then :; elif [[ -n "${STUB_PROPOSAL:-}" ]]; then printf '%s\n' "$STUB_PROPOSAL"; else printf 'region\titalynorth:app-shop-prod-01\nregion\twesteurope:sql-shop\nunplaced\tlegacy-api\nrm -rf /; $(id)\n'; fi ;;
              regions-set.sh)  printf 'regions\t2\twas\t0\n' ;;
              start.sh)   printf 'WHOLE: everything that should be on is on.\n' ;;
            esac
            fi
            printf '\n[stderr]\n' ;;
          "vm run-command create"*)
            for a in "$@"; do case "$a" in @*protected) stat -c '%a' "${a#@}" 2>/dev/null || stat -f '%Lp' "${a#@}"; cp "${a#@}" "$STUB_DIR/protected.copy";; esac; done >> "$STUB_DIR/protected.mode" ;;
          "vm run-command show"*) printf 'CHANNEL SET\n' ;;
          "vm run-command delete"*) exit 0 ;;
          *) echo "stand-in: unexpected call: $args" >&2; exit 9 ;;
        esac
        """;

    private (int Code, string Output) Run(string answers, bool signedIn = true, bool owner = false, bool machine = false, bool two = false, bool unread = false, bool client = false,
        bool origins = false, bool missing = false, bool refused = false, bool regions = false, bool regionsSet = false,
        (string Name, string Value)? stub = null, bool merged = false, Dictionary<string, string>? env = null)
    {
        var az = Path.Combine(_dir, "bin", "az");
        File.WriteAllText(az, string.Join('\n', Az.Split('\n').Select(l => l.StartsWith("        ", StringComparison.Ordinal) ? l[8..] : l)));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(az, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        // Merged: one pipe for both outputs, so that what is said and what is asked keep their order.
        string[] command = merged ? ["-c", "exec /bin/bash \"$0\" \"$@\" 2>&1", Script, "--release", "9.9.9"] : [Script, "--release", "9.9.9"];
        var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", command)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.Combine(_dir, "work"),
        };
        psi.Environment["PATH"] = Path.Combine(_dir, "bin") + ":" + Environment.GetEnvironmentVariable("PATH");
        psi.Environment["STUB_DIR"] = _dir;
        psi.Environment["STUB_SIGNED_IN"] = signedIn ? "1" : "0";
        psi.Environment["STUB_OWNER"] = owner ? "1" : "0";
        psi.Environment["STUB_MACHINE"] = machine ? "1" : "0";
        psi.Environment["STUB_TWO"] = two ? "1" : "0";
        psi.Environment["STUB_UNREAD"] = unread ? "1" : "0";
        psi.Environment["STUB_CLIENT"] = client ? "1" : "0";
        psi.Environment["STUB_ORIGINS"] = origins ? "1" : "0";
        psi.Environment["STUB_MISSING"] = missing ? "1" : "0";
        psi.Environment["STUB_REFUSED"] = refused ? "1" : "0";
        psi.Environment["STUB_REGIONS"] = regions ? "1" : "0";
        psi.Environment["STUB_REGIONS_SET"] = regionsSet ? "1" : "0";
        if (stub is { } s) psi.Environment[s.Name] = s.Value;
        // Nothing of specification 019 comes from the environment of whoever runs the tests.
        foreach (var name in new[] { "STUB_PAGE", "STUB_FAIL", "STUB_NIC", "STUB_NIC_NSG", "STUB_SUBNET", "STUB_SUBNET_NSG", "STUB_RULES", "STUB_SUBNET_RULES", "STUB_VERDICT", "STUB_LOCKED", "STUB_UNLOCKED", "STUB_VERIFIED" })
            psi.Environment.Remove(name);
        foreach (var (name, value) in env ?? []) psi.Environment[name] = value;
        psi.Environment["HOME"] = _dir;
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.StandardInput.Write(answers);
        p.StandardInput.Close();
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout.Result + stderr);
    }

    // The answers of a person, in order: which subscription for the machine (2), group, name, yes it is the machine,
    // administrators, viewers, yes to the hosts, no extra host, the Teams address.
    // <paramref name="origins"/>: the answers about the origins of the database logins, asked only when Azure names some.
    private static string Answers(string hosts = "y\n\n", string teams = Secret, string admins = "ada@example.com, bob@example.com", string roles = "y", string origins = "") =>
        "2\nrg-sentinel\nsentinel-01\ny\n" + admins + "\ncarol@example.com\n" + roles + "\n" + hosts + origins + teams + "\ny\n";

    // What a script sent to the machine carried encoded, decoded.
    private static string Carried(string script)
    {
        var start = script.IndexOf("printf %s \"", StringComparison.Ordinal) + "printf %s \"".Length;
        return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(script[start..script.IndexOf('"', start)]));
    }

    private string Calls => File.Exists(Path.Combine(_dir, "calls.log")) ? File.ReadAllText(Path.Combine(_dir, "calls.log")) : "";

    private static bool CanRun => !OperatingSystem.IsWindows() && File.Exists("/bin/bash");

    [Fact]
    public void Without_a_sign_in_it_says_what_to_do_and_asks_azure_nothing_else()
    {
        if (!CanRun) return;

        var (code, output) = Run("", signedIn: false);

        Assert.Equal(1, code);
        Assert.Contains("you are not signed in to Azure", output);
        Assert.Contains("az login", output);
        Assert.Equal("account show --query [[user.name, tenantId]] -o tsv\n", Calls);
    }

    [Fact]
    public void A_list_to_choose_from_shows_names_and_no_id()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("   1. Production\n", output);
        Assert.Contains("   2. Security\n", output);
        Assert.DoesNotContain("1. aaaaaaaa-0000", output);
    }

    [Fact]
    public void A_machine_that_exists_is_chosen_from_a_list_and_no_name_is_typed()
    {
        if (!CanRun) return;

        // 1: the machine found; then yes it is the one, and the rest as always.
        var (code, output) = Run("1\ny\nada@example.com\ncarol@example.com\ny\ny\n\n" + Secret + "\ny\n", machine: true);

        Assert.True(code == 0, output);
        Assert.Contains("   1. sentinel-01   (group rg-sentinel, subscription Security)\n", output);
        Assert.Contains("   2. a new machine\n", output);
        // A line that is not a machine's name never reaches the list.
        Assert.DoesNotContain("bad name", output);
        Assert.DoesNotContain("Resource group of the machine", output);
        Assert.Contains("vm show --subscription aaaaaaaa-0000-0000-0000-000000000002 -g rg-sentinel -n sentinel-01", Calls);
    }

    [Fact]
    public void Two_workspaces_are_two_watches_and_only_the_new_one_gets_a_name_and_a_key()
    {
        if (!CanRun) return;

        // Both workspaces; a new machine's questions; roles; then the new watch (staging, first in the list): yes, its name,
        // Enter after its key, its hosts; then the watch that exists: its hosts; the Teams address.
        var answers = "1,2\n2\nrg-sentinel\nsentinel-01\ny\n\n\ny\ny\nShop staging\n\ny\n\ny\n\n" + Secret + "\ny\n";
        var (code, output) = Run(answers, two: true);

        Assert.True(code == 0, output);
        Assert.Contains("law-shop-staging   (group rg-shop-staging, subscription Production)", output);
        // The reader's role on each workspace, and on nothing else.
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("/workspaces/law-shop-prod'", request);
        Assert.Contains("/workspaces/law-shop-staging'", request);
        // The workspace the machine watches already keeps its settings: one init only, for the other, as a named watch.
        var init = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh").Single());
        Assert.Contains("azure init --workspace \"11112222-89ab-cdef-0123-456789abcdef\" --name \"Shop staging\"", init);
        Assert.Contains(" --instance lawshopstaging", init);
        Assert.Contains("This watch is set already", output);
        // Each watch's hosts are proposed to that watch, and both are started.
        var proposals = Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Select(File.ReadAllText).ToList();
        Assert.Equal(2, proposals.Count);
        Assert.Single(proposals, t => t.Contains("--instance lawshopstaging"));
        var start = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-start.sh").Single());
        Assert.Contains("for u in intrusion-sentinel-azure@lawshopstaging intrusion-sentinel-azure; do", start);
        Assert.Contains("xrc-alerts test", start);
    }

    [Fact]
    public void A_watch_on_the_machine_that_is_not_understood_stops_before_a_new_one_is_written()
    {
        if (!CanRun) return;

        // The machine answers with a watch whose id cannot be read: the workspace chosen is then "not watched yet".
        var (code, output) = Run(Answers(), unread: true);

        Assert.Equal(1, code);
        Assert.Contains("a watch on the machine was not understood", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh"));
    }

    [Theory]
    [InlineData("010")]
    [InlineData("0")]
    [InlineData("3")]
    [InlineData("1;id")]
    public void An_answer_that_is_not_a_number_of_the_list_chooses_nothing(string answer)
    {
        if (!CanRun) return;

        var (code, output) = Run(string.Concat(Enumerable.Repeat(answer + "\n", 5)), two: true);

        Assert.Equal(1, code);
        Assert.Contains("no choice was made", output);
        Assert.DoesNotContain("vm show", Calls);
    }

    [Fact]
    public void A_machine_that_reads_the_logs_with_an_identity_made_for_it_uses_that_one_for_a_new_workspace()
    {
        if (!CanRun) return;

        var answers = "1,2\n2\nrg-sentinel\nsentinel-01\ny\n\n\ny\ny\nShop staging\n\ny\n\ny\n\n" + Secret + "\ny\n";
        var (code, output) = Run(answers, two: true, client: true);

        Assert.True(code == 0, output);
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("--assignee-object-id '44444444-4444-4444-4444-444444444444'", request);
        Assert.DoesNotContain("22222222-2222-2222-2222-222222222222", request);
        var init = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh").Single());
        Assert.Contains(" --client-id 33333333-3333-3333-3333-33333333aaaa --instance lawshopstaging", init);
    }

    [Fact]
    public void A_person_who_may_not_give_roles_gets_everything_else_done_and_one_complete_request()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        // No role was attempted: the permission was read first.
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.Contains("not yours to give", output);
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("--assignee-object-id '22222222-2222-2222-2222-222222222222' --assignee-principal-type ServicePrincipal --role 'Log Analytics Data Reader'", request);
        Assert.Contains("--assignee 'ada@example.com' --role 'Virtual Machine Administrator Login'", request);
        Assert.Contains("--assignee 'bob@example.com' --role 'Virtual Machine Administrator Login'", request);
        Assert.Contains("--assignee 'carol@example.com' --role 'Virtual Machine User Login'", request);
        Assert.DoesNotContain("--assignee 'carol@example.com' --role 'Virtual Machine Administrator Login'", request);
        // Each role on the narrowest thing: the machine or the workspace, the group only to see the machine.
        Assert.Contains("/providers/Microsoft.Compute/virtualMachines/sentinel-01'", request);
        Assert.Contains("/workspaces/law-shop-prod'", request);
        Assert.DoesNotContain("--role 'Owner'", request);
        Assert.DoesNotContain("--role 'Contributor'", request);
        // The roles were shown and agreed to before any was given or requested.
        Assert.Contains("These roles, and no other:", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void A_person_who_may_give_roles_gives_exactly_those_named()
    {
        if (!CanRun) return;
        // Run where there are files, as from the repository: Azure's pattern * must not become their names.
        File.WriteAllText(Path.Combine(_dir, "work", "README.md"), "");
        Directory.CreateDirectory(Path.Combine(_dir, "work", "docs"));

        var (code, output) = Run(Answers(), owner: true);

        Assert.True(code == 0, output);
        var created = Calls.Split('\n').Where(l => l.StartsWith("role assignment create", StringComparison.Ordinal)).ToList();
        Assert.Equal(7, created.Count);   // the machine's identity; two administrators and one viewer, each with Reader to see the machine
        Assert.Single(created, l => l.Contains("Log Analytics Data Reader", StringComparison.Ordinal));
        Assert.Equal(2, created.Count(l => l.Contains("Virtual Machine Administrator Login", StringComparison.Ordinal)));
        Assert.Single(created, l => l.Contains("Virtual Machine User Login", StringComparison.Ordinal));
        Assert.Equal(3, created.Count(l => l.Contains("--role Reader", StringComparison.Ordinal)));
        Assert.False(File.Exists(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt")));
    }

    [Fact]
    public void Only_the_hosts_that_are_exactly_a_resource_are_proposed_and_approved_after_a_yes()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("YOURS", output);
        Assert.Contains("app-shop-prod-01.azurewebsites.net   <- app-shop-prod-01 (rg-shop-prod, Production)", output);
        Assert.Contains("NOT PLACED", output);
        Assert.Contains("INTERNAL ADDRESSES: never proposed", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh").Single());
        // Added to what is approved, never replacing it; and only the proposed host.
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure hosts add\n", set);
        Assert.Equal("app-shop-prod-01.azurewebsites.net\n", Carried(set));
        // The list of the resources went to the machine with the subscription's name, for the person who reads it.
        var propose = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single());
        Assert.Contains("app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\tProduction\t2025-01-01T00:00:00Z\n", Carried(propose));
    }

    [Fact]
    public void Every_name_azure_gives_to_a_resource_goes_to_the_machine_and_a_question_that_fails_stops_nothing()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        var inventory = Carried(File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single()));
        Assert.Contains("https://cosmos-shop-westeurope.documents.azure.com:443/\tcosmos-shop\t", inventory);
        Assert.Contains("cosmos-shop.gremlin.cosmos.azure.com\tcosmos-shop\t", inventory);
        Assert.Contains("https://ai-shop.services.ai.azure.com\tai-shop\t", inventory);
        Assert.Contains("https://westeurope-1.in.applicationinsights.azure.com\tappi-shop\t", inventory);
        // What is not a host name never travels, and no line twice.
        Assert.DoesNotContain("$(id)", inventory);
        var lines = inventory.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(lines.Length, lines.Distinct().Count());
        // Each question asks one property, and builds the graph's name only from the account's own.
        var script = File.ReadAllText(Script);
        Assert.Contains("mv-expand l = properties.locations | extend h = tostring(l.documentEndpoint)", script);
        Assert.Contains("where tostring(c.name) =~ 'EnableGremlin' | extend h = strcat(tolower(name), '.gremlin.cosmos.azure.com')", script);
    }

    [Fact]
    public void The_addresses_the_resources_leave_from_are_proposed_in_two_groups_and_only_a_yes_approves()
    {
        if (!CanRun) return;

        // Yes to the organisation's own public addresses, no to those shared with other customers of Azure.
        var (code, output) = Run(Answers(origins: "y\nn\n"), origins: true);

        Assert.True(code == 0, output);
        Assert.Contains("YOURS ALONE, WHILE THE RESOURCE EXISTS: public addresses of your subscriptions, such as a NAT gateway, a firewall or a machine (3)", output);
        // What is approved already is not asked again.
        Assert.Contains("  nat-shop (rg-shop-prod, Production): 198.51.100.7\n", output);
        // A resource made lately is marked, as a new host is.
        Assert.Contains("  pip-sandbox (rg-sandbox, Production): 198.51.100.66   NEW: created 2999-01-01, look twice\n", output);
        Assert.Contains("When you delete one of these resources its address goes back to Azure: remove the origin then", output);
        // Addresses are counted, not rows: two apps share one.
        Assert.Contains("SHARED WITH OTHER CUSTOMERS OF AZURE: the addresses Azure gives to your web apps and container apps to go out (3)", output);
        Assert.Contains("  app-shop-prod-01 (rg-shop-prod, Production): 203.0.113.17, 203.0.113.18\n", output);
        Assert.DoesNotContain("badcolons", output);
        Assert.DoesNotContain("badshort", output);
        Assert.Contains("  ca-shop (rg-shop-prod, Production): 2001:db8:1:2::9\n", output);
        Assert.Contains("approving them also silences a login of theirs to your database", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-set.sh").Single());
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add\n", set);
        // Only what a person said yes to, and only addresses: no name, no network, no command, whatever Azure returned.
        Assert.Equal("198.51.100.66\n198.51.100.7\n198.51.100.9\n", Carried(set));
        Assert.DoesNotContain("evil.example.org", output);
        Assert.DoesNotContain("$(id)", output);
        Assert.DoesNotContain("`id`", output);
        Assert.Contains("Approved now: 4 origin(s) in all.", output);
    }

    // The scripts sent to the machine, in the order they were sent.
    private List<(int Order, string Name, string Text)> Sent() =>
        [.. Directory.GetFiles(Path.Combine(_dir, "sent")).Select(f => (Name: Path.GetFileName(f).Split('-', 2), Path: f))
            .Select(f => (int.Parse(f.Name[0], System.Globalization.CultureInfo.InvariantCulture), f.Name[1], File.ReadAllText(f.Path))).OrderBy(f => f.Item1)];

    private string One(string name) => Assert.Single(Sent(), s => s.Name == name).Text;

    [Fact]
    public void The_regions_of_the_resources_are_proposed_and_a_yes_writes_exactly_those()
    {
        if (!CanRun) return;

        // The question on the regions comes after the one on the sources.
        var (code, output) = Run(Answers(origins: "y\n\ny\n"), missing: true, regions: true);

        Assert.True(code == 0, output);
        var names = Sent().Select(s => s.Name).ToList();
        Assert.Equal(["regions-list.sh", "regions-propose.sh", "regions-set.sh"], names.Where(n => n.StartsWith("regions-", StringComparison.Ordinal)));
        Assert.True(names.IndexOf("sources-set.sh") < names.IndexOf("regions-list.sh"), string.Join(", ", names));
        Assert.Equal("/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions list | cut -c1-60\n", One("regions-list.sh"));
        Assert.Contains("/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions propose --inventory \"$f\"", One("regions-propose.sh"));
        var inventory = Carried(One("regions-propose.sh"));
        Assert.Contains("italynorth\tapp-shop-prod-01\n", inventory);
        Assert.Contains("westeurope\tsql-shop\n", inventory);
        var set = One("regions-set.sh");
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions set\n", set);
        Assert.Equal("italynorth:app-shop-prod-01\nwesteurope:sql-shop\n", Carried(set));
        // The person reads the proposal, and what is in no region.
        Assert.Contains("italynorth", output);
        Assert.Contains("sql-shop", output);
        Assert.Contains("legacy-api", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Theory]
    [InlineData("n\n")]
    [InlineData("\n")]
    public void Without_a_yes_no_region_is_written_and_the_setup_ends_well(string answer)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: answer), regions: true);

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void No_name_or_location_of_a_resource_can_become_a_command_or_reach_the_screen_as_it_is()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "y\n"), regions: true);

        Assert.True(code == 0, output);
        Assert.All(Sent().Where(s => s.Name.StartsWith("regions-", StringComparison.Ordinal)), s =>
        {
            Assert.DoesNotContain("rm -rf", s.Text);
            Assert.DoesNotContain("$(id)", s.Text);
            Assert.DoesNotContain("`id`", s.Text);
            Assert.DoesNotContain("shop\"x", s.Text);
        });
        var propose = One("regions-propose.sh");
        Assert.Equal(2, propose.TrimEnd('\n').Split('\n').Length);
        // The list itself was checked here first: a location is a word, a name holds nothing a shell reads.
        var inventory = Carried(propose);
        Assert.All(inventory.TrimEnd('\n').Split('\n'), l => Assert.Matches("^[A-Za-z0-9]+\t[^\t'\"`$;\\\\]+$", l));
        Assert.DoesNotContain("rm -rf", inventory);
        var set = Carried(One("regions-set.sh"));
        Assert.DoesNotContain("rm -rf", set);
        Assert.DoesNotContain("$(id)", set);
        Assert.DoesNotContain("rm -rf", output);
        Assert.DoesNotContain("$(id)", output);
        Assert.DoesNotContain("`id`", output);
    }

    [Fact]
    public void With_no_resource_found_nothing_is_asked_about_regions_and_the_answers_are_not_shifted()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void Regions_that_are_set_already_are_kept_said_and_neither_proposed_nor_written()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, regionsSet: true);

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-list.sh");
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Matches("(?i)(region[^\n]*(already|kept))|((already|kept)[^\n]*region)", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void With_one_proposed_region_a_person_is_told_before_the_question_that_every_attempt_has_a_line()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "y\n"), regions: true, merged: true,
            stub: ("STUB_PROPOSAL", "region\titalynorth\nunplaced\tlegacy-api"));

        Assert.True(code == 0, output);
        var question = output.IndexOf("Show these regions on the map?", StringComparison.Ordinal);
        Assert.True(question >= 0, output);
        Assert.Contains("every attempt has a line to it", output[..question]);
        Assert.Equal("italynorth\n", Carried(One("regions-set.sh")));
    }

    [Fact]
    public void A_workspace_that_does_not_answer_the_proposal_is_said_as_that_and_not_as_no_region_found()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL", "the workspace did not answer: HTTP 500"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains("did not answer", output);
        Assert.DoesNotMatch("(?i)no region (was )?found", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Theory]
    [InlineData("STUB_PROPOSE", "silent", "the machine gave no answer")]
    [InlineData("STUB_PROPOSE", "fail", "the machine did not answer")]
    [InlineData("STUB_PROPOSAL", "note\tthe log names no component in the last day", "the log names no component in the last day")]
    [InlineData("STUB_PROPOSAL", "unplaced\tothers: the log names too many components to read them all", "the log names too many components to read them all")]
    public void A_proposal_with_no_region_says_why_asks_nothing_and_the_setup_ends_well(string name, string value, string said)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: (name, value));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains(said, output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Theory]
    [InlineData("unplaced\tlegacy-api", "in no region found: legacy-api")]
    [InlineData("note\tthe log names no component in the last day", "the log names no component in the last day")]
    public void A_proposal_of_only_what_could_not_be_placed_says_that_no_region_was_found_and_shows_it(string proposal, string shown)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL", proposal));

        Assert.True(code == 0, output);
        Assert.Contains("No region was found", output);
        Assert.Contains(shown, output);
        Assert.DoesNotContain("no region is proposed for the map:", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void An_error_the_machine_says_after_a_note_is_the_reason_and_not_that_no_region_was_found()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL",
            "note\tthe components of app-insights could not be read\nthere are too many components or regions to propose: set them by hand (azure regions set)"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains("too many components or regions", output);
        Assert.DoesNotContain("No region was found", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void When_azure_gives_no_resource_that_can_be_placed_it_is_said_and_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("Azure shows you no web app", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void Locations_that_azure_does_not_give_are_said_as_not_read_and_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PLACES_FAIL", "1"));

        Assert.True(code == 0, output);
        Assert.Contains("the regions of your resources could not be read", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void A_region_written_by_hand_with_capitals_is_set_already_and_is_kept()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_LISTED", "ItalyNorth:web-old"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-list.sh");
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Matches("(?i)(region[^\n]*(already|kept))|((already|kept)[^\n]*region)", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void A_workspace_that_refuses_the_machine_is_said_and_the_setup_goes_on_to_the_end()
    {
        if (!CanRun) return;

        // No question about hosts is asked: the answers go straight to the channel.
        var (code, output) = Run(Answers(hosts: ""), refused: true);

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: the machine cannot read the workspace yet: the workspace refuses the machines identity", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh"));
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh"));
    }

    [Fact]
    public void A_source_that_never_reached_the_workspace_is_left_out_only_after_a_yes()
    {
        if (!CanRun) return;

        // Yes for the first one that is missing, Enter for the second: only the first is left out.
        var (code, output) = Run(Answers(origins: "y\n\n"), missing: true);

        Assert.True(code == 0, output);
        Assert.Contains("The logs of 'defender' never reached this workspace. Leave them out of this watch", output);
        Assert.Contains("sql-audit: kept.", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-sources-set.sh").Single());
        Assert.Equal("/opt/intrusion-sentinel/IntrusionSentinel.Server azure sources off defender\n", set);
        // A name that is not one of the fixed list is never asked about and never written.
        Assert.DoesNotContain("evil", output);
    }

    [Fact]
    public void With_every_source_there_nothing_is_asked_and_nothing_is_left_out()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.DoesNotContain("Leave them out of this watch", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-sources-set.sh"));
    }

    [Fact]
    public void Without_a_yes_no_origin_is_approved_and_without_addresses_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "n\nn\n"), origins: true);
        Assert.True(code == 0, output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-set.sh"));
        Assert.Contains("No origin was approved.", output);
        Assert.Contains("None of them is approved. To approve only some, on the machine: azure origins add <address>.", output);

        // Azure names no address: one sentence, no question, and the answers that follow are not taken for it.
        Directory.Delete(Path.Combine(_dir, "sent"), true);
        Directory.CreateDirectory(Path.Combine(_dir, "sent"));
        var (plain, said) = Run(Answers());
        Assert.True(plain == 0, said);
        Assert.Contains("No outgoing address was found for your resources", said);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-*.sh"));
        Assert.Contains("The Teams channel is set.", said);
    }

    [Fact]
    public void Without_a_yes_no_host_is_approved_and_the_watch_is_not_started_by_the_setup()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(hosts: "\n"));

        Assert.True(code == 0, output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh"));
        Assert.Contains("no host was approved", output);
        var start = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-start.sh").Single());
        Assert.Contains("for u in ; do", start);
    }

    [Fact]
    public void Nothing_that_azure_returns_can_become_a_command_on_the_machine()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        var propose = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single());
        // The script that runs as root holds the list only encoded: letters, digits and + / =, never a line of data.
        Assert.DoesNotContain("SENTINEL_INVENTORY", propose);
        Assert.DoesNotContain("rm -rf", propose);
        Assert.DoesNotContain("evil.example.org", propose);
        Assert.Equal(2, propose.TrimEnd('\n').Split('\n').Length);
        // And the list itself was checked here first: what is not a line of it is gone, odd characters are replaced.
        var carried = Carried(propose);
        Assert.DoesNotContain("SENTINEL_INVENTORY", carried);
        Assert.DoesNotContain("rm -rf", carried);
        Assert.Contains("evil.example.org\tname?(id)?id??rm\t", carried);
        // The two lines of the first question, and one for each of the four other names of a resource (specification 016).
        Assert.Equal(6, carried.TrimEnd('\n').Split('\n').Length);
    }

    [Theory]
    [InlineData("ada@example.com\"; rm -rf ~ #")]
    [InlineData("$(id)@example.com")]
    [InlineData("ada@example.com' ; id '")]
    [InlineData("--role Owner")]
    public void A_name_that_is_not_a_sign_in_name_stops_before_any_role_is_given_or_requested(string admins)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(admins: admins), owner: true);

        Assert.Equal(1, code);
        Assert.Contains("is not a person's sign-in name", output);
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.False(File.Exists(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt")));
    }

    [Fact]
    public void Without_a_yes_no_role_is_given_or_requested()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(roles: ""), owner: true);

        Assert.True(code == 0, output);
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.Contains("no role was given or requested", output);
    }

    [Fact]
    public void No_secret_is_on_a_command_line_or_in_what_is_sent_as_a_script()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        // The Teams address: never in the arguments of a call, never echoed, only in a file nobody else reads.
        Assert.DoesNotContain("FakeSignatureForTestsOnly", Calls);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", output);
        Assert.All(Directory.GetFiles(Path.Combine(_dir, "sent")), f => Assert.DoesNotContain("FakeSignatureForTestsOnly", File.ReadAllText(f)));
        Assert.Equal("600", File.ReadAllText(Path.Combine(_dir, "protected.mode")).Trim());
        Assert.Equal("TEAMS_WORKFLOW_URL=" + Secret, File.ReadAllText(Path.Combine(_dir, "protected.copy")));
        Assert.Contains("--protected-parameters @", Calls);
        Assert.Contains("got " + Secret.Length + " characters", output);
    }

    [Fact]
    public void An_address_that_is_not_a_teams_workflow_stops_before_anything_is_sent()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(teams: "https://evil.example/hook?sig=FakeSignatureForTestsOnly"));

        Assert.Equal(1, code);
        Assert.Contains("not the address of a Teams workflow", output);
        Assert.DoesNotContain("run-command create", Calls);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", output + Calls);
    }

    [Fact]
    public void The_script_never_tells_a_person_to_run_a_command_while_it_works()
    {
        var text = File.ReadAllText(Script);

        // What it cannot do goes in one file for an administrator; the only command it names to the person is the sign-in.
        Assert.Contains("sentinel-request-for-administrator.txt", text);
        Assert.DoesNotContain("run this command", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("paste the output", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("--protected-parameters @", text);
        Assert.Contains("set -euo pipefail", text);
    }

    // T049, for the step of specification 019 alone (contracts/setup-firewall.md: "here or anywhere in this step").
    [Fact]
    public void The_step_who_may_open_the_page_names_no_command_but_the_installer_of_an_older_site()
    {
        var text = File.ReadAllText(Script).Replace("\r", "", StringComparison.Ordinal);
        var start = text.IndexOf("who may open the page (specification 019)", StringComparison.Ordinal);
        var end = start < 0 ? -1 : text.IndexOf("\npage_access\n", start, StringComparison.Ordinal);
        Assert.True(end > start && start > 0, "the step stands between its heading and the call of page_access");

        AssertOnlyTheInstallerOfTheSiteIsNamed(CommandsNamed(text[start..end]));
    }

    private static void AssertOnlyTheInstallerOfTheSiteIsNamed(List<string> named)
    {
        const string theOne = "\"on the machine, run the installer of the package, sudo ./install.sh, without --no-dashboard,";
        var others = named.Where(l => !l.Contains(theOne, StringComparison.Ordinal)).ToList();
        Assert.True(others.Count == 0, "lines that name a command for a person:\n" + string.Join('\n', others));
        Assert.Single(named);
    }

    // The lines of the script that name a command to a person: any line, not a comment, with "sudo "; and a quoted text of
    // a line that says something (say, warn, stop, ask, echo, or a why / what to do) with another command in it. Not seen:
    // a text printed by printf or a heredoc without "sudo", one built across lines, and what the machine's programs write.
    // The request for the administrator is printf into a file, on purpose. "az login", the sign-in, is the one command the
    // setup has always named (specification 007).
    private static List<string> CommandsNamed(string script) =>
        [.. script.Replace("\r", "", StringComparison.Ordinal).Split('\n').Select(l => l.Trim())
            .Where(l => !l.StartsWith('#'))
            .Where(l => l.Contains("sudo ", StringComparison.Ordinal) || Said(l).Any(NamesACommand))];

    private static IEnumerable<string> Said(string line)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(line, @"\b(say|warn|stop|ask|agree|secret|show_key|page_left|echo)\s+[""'$]|\b(why|todo|headline|stays|entra|PAGE_WHY)="))
            return [];
        var own = System.Text.RegularExpressions.Regex.Replace(line, @"\$\([^()]*\)", "");
        return System.Text.RegularExpressions.Regex.Matches(own, @"""(?:\\.|[^""\\])*""|'[^']*'").Select(m => m.Value);
    }

    private static bool NamesACommand(string said) =>
        System.Text.RegularExpressions.Regex.IsMatch(
            said.Replace("az login", "", StringComparison.Ordinal).Replace("az account show gives no account", "", StringComparison.Ordinal),
            @"sudo\s|\./install\.sh|\bxrc-[a-z]|\baz [a-z]|\bazure (init|check|hosts|origins|regions|sources)\b");

    // ---- specification 019: who may open the page (contracts/setup-firewall.md) ----

    private const string Sub = "/subscriptions/aaaaaaaa-0000-0000-0000-000000000002/resourceGroups/rg-sentinel/providers/";
    private const string MachineId = Sub + "Microsoft.Compute/virtualMachines/sentinel-01";
    private const string CardId = Sub + "Microsoft.Network/networkInterfaces/sentinel-01-nic";
    private const string SubnetId = Sub + "Microsoft.Network/virtualNetworks/sentinel-01-vnet/subnets/sentinel";
    private const string CardNsg = Sub + "Microsoft.Network/networkSecurityGroups/sentinel-01-nsg";
    private const string SubnetNsg = Sub + "Microsoft.Network/networkSecurityGroups/nsg-subnet";

    private const string DecidesNow = "Who may open the page: the firewall of Azure decides. Nothing is configured on the machine.";
    private const string DoesNot = "Who may open the page: the firewall of Azure does NOT decide, and the machine's own list goes on deciding.";
    private const string NoLonger = "Who may open the page: the firewall of Azure NO LONGER decides: the machine's own list decides from now.";

    // The rules as `az network nsg show` is read: priority, direction, access, protocol, sources, ports, destinations,
    // source ports, name.
    private static string Nsg(params (string Source, string Name)[] allow) => string.Join('\n',
        allow.Select((a, i) => $"{100 + i}\tInbound\tAllow\tTcp\t{a.Source}\t8471\t*\t*\t{a.Name}")
            .Append("65000\tInbound\tAllow\t*\tVirtualNetwork\t*\tVirtualNetwork\t*\tAllowVnetInBound")
            .Append("65500\tInbound\tDeny\t*\t*\t*\t*\t*\tDenyAllInBound"));

    // What `xrc-page lock state` prints: three lines of fixed words (decision D2).
    private static string State(string state, string choice, string by) => $"state\t{state}\nchoice\t{choice}\nby\t{by}";

    // The choice and who made it that go with a state, where a test does not say them.
    private static string ChoiceOf(string state, string by) => state switch
    {
        "cloud" or "off" => "cloud",
        "list" => "list",
        "none" => "none",
        _ => by == "-" ? "none" : "list",
    };

    // What the machine says of the page: whether it is installed, its port, the sign-in, how many entries the list has
    // beyond the default, and the three words of the lock's state.
    private static string PageState(string signin = "password", string chosen = "none", string by = "-", int extra = 0, string port = "8471", string? choice = null) =>
        $"page\tyes\nport\t{port}\nsignin\t{signin}\nextra\t{extra}\n" + State(chosen, choice ?? ChoiceOf(chosen, by), by);

    private static string Verdict(string verdict, int groups = 1, string network = "yes", params string[] sources) => string.Join('\n',
        new[] { $"verdict\t{verdict}", $"groups\t{groups}", $"sources\t{sources.Length}", $"network\t{network}", "more\tno", "unread\tno" }.Concat(sources.Select(s => "source\t" + s)));

    private static readonly string[] Offices = ["203.0.113.10", "203.0.113.11", "198.51.100.20"];

    private static Dictionary<string, string> Page(string? state = null, string? verdict = null) => new()
    {
        ["STUB_PAGE"] = state ?? PageState(),
        ["STUB_NIC"] = CardId,
        ["STUB_NIC_NSG"] = CardNsg,
        ["STUB_SUBNET"] = SubnetId,
        ["STUB_RULES"] = Nsg(("203.0.113.10,203.0.113.11,198.51.100.20", "office")),
        ["STUB_VERDICT"] = verdict ?? Verdict("some", sources: Offices),
        ["STUB_LOCKED"] = TurnedOnSaid + "\n" + State("cloud", "cloud", "setup"),
        ["STUB_UNLOCKED"] = GivenBackSaid + "\n" + State("list", "list", "setup"),
        ["STUB_VERIFIED"] = "lock: the machine's own list decides\n" + State("list", "list", "setup"),
    };

    private const string TurnedOnSaid = "The firewall of Azure now decides who reaches the page. The machine's list (0 entries beyond the default) is kept and not used.";

    private const string GivenBackSaid = "The machine's own list decides now. The page answers: 1 entry (sudo xrc-page allow list).\n" +
                                         "To give the decision back to Azure: sudo xrc-page lock azure";

    private List<string> Of(string command) =>
        [.. Sent().Select(s => s.Text).Where(t => System.Text.RegularExpressions.Regex.IsMatch(t, "xrc-page\"? lock " + command))];
    private List<string> TurnedOn() => Of("azure");
    private List<string> GivenBack() => Of("machine");
    private List<string> Verified() => Of("verify");
    private List<string> RulesSent() => [.. Sent().Select(s => s.Text).Where(t => t.Contains("page firewall"))];

    private static string Unquoted(string script) => script.Replace("\"", "").Replace("'", "");

    private (int Code, string Output) Setup(Dictionary<string, string> env, bool existing = false) => existing
        ? Run("1\ny\nada@example.com\ncarol@example.com\ny\ny\n\n" + Secret + "\ny\n", machine: true, env: env)
        : Run(Answers(), env: env);

    [Fact]
    public void A_new_machine_gets_the_cloud_firewall_as_the_one_place_and_is_told_where_the_rule_is()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page());

        Assert.True(code == 0, output);
        Assert.Contains(DecidesNow + "\n", output);
        Assert.Contains("  The rule is written in Azure: portal -> sentinel-01 -> Networking -> inbound rule, TCP, destination port 8471, from your addresses.\n", output);
        Assert.Contains("  Read now: port 8471 open to 3 address(es) or network(s): 203.0.113.10, 203.0.113.11, 198.51.100.20\n", output);
        Assert.Contains("  The machine's own virtual network also reaches the sign-in, as Azure's default rule lets it.\n", output);
        var on = Unquoted(Assert.Single(TurnedOn()));
        Assert.Matches("xrc-page lock azure --machine " + System.Text.RegularExpressions.Regex.Escape(MachineId) +
                       @" --verdict some --groups 1 --sources 3 --network yes --read-at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?Z", on);
        Assert.Empty(GivenBack());
        // Installed and started first, the final check after.
        var sent = Sent();
        var lockAt = sent.FindIndex(s => System.Text.RegularExpressions.Regex.IsMatch(s.Text, "xrc-page\"? lock azure"));
        Assert.True(lockAt > sent.FindIndex(s => s.Name == "state.sh") && lockAt < sent.FindIndex(s => s.Name == "start.sh"),
            string.Join(", ", sent.Select(s => s.Name)));
    }

    [Fact]
    public void The_rules_go_to_the_machine_encoded_with_the_page_s_port_and_no_name()
    {
        if (!CanRun) return;

        var env = Page(PageState(port: "9443"));
        env["STUB_SUBNET_NSG"] = SubnetNsg;
        env["STUB_SUBNET_RULES"] = Nsg(("198.51.100.0/24", "vpn"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        var sent = Assert.Single(RulesSent());
        Assert.Matches(@"IntrusionSentinel\.Server page firewall --rules ""?\$\w+""? --port 9443", sent);
        var rules = Carried(sent).TrimEnd('\n').Split('\n');
        // Both groups, every rule: a group, then priority, direction, access, protocol, sources, ports, destinations and
        // source ports. No name.
        Assert.Equal(6, rules.Length);
        Assert.All(rules, r => Assert.Matches("^[^\t]+\t\\d+\t(Inbound|Outbound)\t(Allow|Deny)\t[^\t]+\t[^\t]+\t[^\t]+\t[^\t]+\t[^\t]+$", r));
        Assert.Equal(2, rules.Select(r => r.Split('\t')[0]).Distinct().Count());
        Assert.Contains("destination port 9443", output);
    }

    // FR-006: every identifier before it is an argument, and no call that writes.
    [Fact]
    public void The_network_is_only_read()
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_SUBNET_NSG"] = SubnetNsg;
        env["STUB_SUBNET_RULES"] = Nsg();
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        var network = Calls.Split('\n').Where(l => l.StartsWith("network ", StringComparison.Ordinal)).ToList();
        Assert.Contains(network, l => l.StartsWith("network nic show ", StringComparison.Ordinal) && l.Contains(CardId.Split('/')[^1]));
        Assert.Contains(network, l => l.StartsWith("network vnet subnet show ", StringComparison.Ordinal));
        Assert.Equal(2, network.Count(l => l.StartsWith("network nsg show ", StringComparison.Ordinal)));
        Assert.All(network, l => Assert.Matches("^network (nic|vnet subnet|nsg) show ", l));
    }

    [Fact]
    public void The_step_asks_no_question()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), merged: true, env: Page());

        Assert.True(code == 0, output);
        var step = output.IndexOf("\n== Who may open the page\n", StringComparison.Ordinal);
        Assert.True(step >= 0, output);
        var next = output.IndexOf("\n== ", step + 5, StringComparison.Ordinal);
        var said = output[step..(next < 0 ? output.Length : next)];
        Assert.DoesNotContain("[y/N]", said);
        Assert.DoesNotContain("Press Enter", said);
        Assert.DoesNotContain("xrc-page", said);
        // The answers that follow are not taken by it.
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void A_machine_set_up_before_this_version_is_told_that_its_list_no_longer_decides()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(extra: 3)), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("Who may open the page: from now on the firewall of Azure decides. The machine's list (3 entries beyond the default) no longer decides; it is kept. The rule in Azure is enough.", output);
        Assert.Single(TurnedOn());
    }

    [Theory]
    [InlineData("cloud", "setup")]
    // The setup gave the decision back before: it may turn the mode on again.
    [InlineData("list", "setup")]
    // Nothing chosen, and a record that cannot be understood.
    [InlineData("none", "-")]
    [InlineData("none", "-", "unreadable")]
    public void A_later_run_turns_the_mode_on_or_keeps_it(string chosen, string by, string? choice = null)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: chosen, by: by, choice: choice)), existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Empty(GivenBack());
    }

    [Fact]
    public void A_person_s_choice_of_the_machine_s_list_is_kept_and_said_in_one_line()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: "list", by: "person")), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept.", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.Empty(Verified());
        Assert.DoesNotContain("xrc-page", output);
    }

    [Fact]
    public void With_no_rule_for_the_port_the_mode_is_on_and_the_person_is_told_to_write_the_rule()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(verdict: Verdict("closed")));

        Assert.True(code == 0, output);
        Assert.Contains("Read now: port 8471 closed to the internet. To let an office in, write the rule above.", output);
        Assert.Contains("--verdict closed", Unquoted(Assert.Single(TurnedOn())));
    }

    [Fact]
    public void A_wide_range_is_shown_and_warned_about_and_the_setup_goes_on()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(verdict: Verdict("wide", sources: "198.51.0.0/15")));

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is open to a wide range (198.51.0.0/15): look at the rule again.", output);
        Assert.Contains("--verdict wide", Unquoted(Assert.Single(TurnedOn())));
    }

    // FR-008
    [Fact]
    public void Open_to_everyone_with_Entra_turns_the_mode_on_and_says_that_the_whole_internet_reaches_the_sign_in()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(signin: "entra"), Verdict("everyone")));

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is OPEN TO EVERYONE in the network security group: the whole internet reaches the sign-in. Only the Microsoft Entra ID sign-in stands before the page.", output);
        Assert.Contains("--verdict everyone", Unquoted(Assert.Single(TurnedOn())));
    }

    // AC-004
    [Fact]
    public void A_port_open_to_everyone_with_a_password_never_turns_the_mode_on()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(verdict: Verdict("everyone")));

        Assert.True(code == 0, output);
        Assert.Contains(DoesNot + "\n" +
                        "  why: port 8471 is open to everyone in the network security group, and people sign in with a password kept on the machine.\n" +
                        "  what to do: narrow the rule for port 8471 in Azure to your addresses, or turn the Microsoft Entra ID sign-in on. Then start this setup again.\n", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.DoesNotContain(DecidesNow, output);
    }

    // AC-005: the port was opened after an earlier run; this run reads it and gives the decision back.
    [Fact]
    public void A_later_run_that_reads_everyone_with_a_password_gives_the_decision_back()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: "cloud", by: "setup"), Verdict("everyone")), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(NoLonger, output);
        Assert.Contains("why: port 8471 is open to everyone in the network security group", output);
        Assert.Contains("xrc-page lock machine --for-setup", Unquoted(Assert.Single(GivenBack())));
        Assert.Empty(TurnedOn());
    }

    // AC-006
    [Theory]
    [InlineData("none", "-", DoesNot, 0)]
    [InlineData("cloud", "setup", NoLonger, 1)]
    public void With_no_network_security_group_the_mode_is_not_turned_on(string chosen, string by, string begins, int givenBack)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: chosen, by: by), Verdict("none", groups: 0, network: "no"));
        env.Remove("STUB_NIC_NSG");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(begins + "\n" +
                        "  why: no network security group stands in front of the machine: nothing in Azure refuses anyone.\n" +
                        "  what to do: put a network security group on the machine's subnet or network card. Then start this setup again.\n", output);
        Assert.Empty(TurnedOn());
        Assert.Equal(givenBack, GivenBack().Count);
    }

    [Theory]
    [InlineData("nic")]
    [InlineData("subnet")]
    [InlineData("nsg")]
    public void A_firewall_that_cannot_be_read_turns_nothing_on_and_leaves_what_there_is(string fails)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "cloud", by: "setup"));
        env["STUB_SUBNET_NSG"] = SubnetNsg;
        env["STUB_SUBNET_RULES"] = Nsg();
        env["STUB_FAIL"] = fails;
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Matches("(?i)(could not be read|was not read|not be read)", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.Contains("The Teams channel is set.", output);
    }

    [Theory]
    [InlineData("STUB_NIC", "--output=elsewhere")]
    [InlineData("STUB_NIC_NSG", Sub + "Microsoft.Network/networkSecurityGroups/nsg\";id;\"")]
    [InlineData("STUB_NIC_NSG", "--query")]
    [InlineData("STUB_SUBNET", "/subscriptions/x; id")]
    public void An_identifier_that_has_not_its_form_is_never_an_argument(string name, string value)
    {
        if (!CanRun) return;

        var env = Page();
        env[name] = value;
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        // "--query" is also the script's own option: what must not be is the value as the thing asked about.
        Assert.DoesNotContain(Calls.Split('\n'), l => l.StartsWith("network ", StringComparison.Ordinal) &&
            (value == "--query" ? l.Contains("--ids --query", StringComparison.Ordinal) : l.Contains(value, StringComparison.Ordinal)));
        // Half a firewall is never judged.
        Assert.Empty(TurnedOn());
    }

    [Theory]
    [InlineData("STUB_VERDICT", "verdict\tsome; rm -rf /\ngroups\t1\nsources\t1\nnetwork\tyes")]
    [InlineData("STUB_VERDICT", "verdict\tsome\ngroups\t1;id\nsources\t1\nnetwork\tyes")]
    [InlineData("STUB_VERDICT", "")]
    [InlineData("STUB_PAGE", "page\tyes\nport\t8471;id\nsignin\tpassword\nextra\t0\nstate\tnone\nchoice\tnone\nby\t-")]
    public void An_answer_of_the_machine_that_is_not_fixed_words_and_numbers_goes_no_further(string name, string value)
    {
        if (!CanRun) return;

        var env = Page();
        env[name] = value;
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Empty(TurnedOn());
        Assert.All(Sent(), s => Assert.DoesNotContain(";id", s.Text));
        Assert.DoesNotContain("rm -rf", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    // AC-009
    [Fact]
    public void No_name_of_a_rule_or_of_a_group_reaches_the_machine_or_the_screen()
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_RULES"] = Nsg(("203.0.113.10", "office\"; touch HOSTILE; \""), ("203.0.113.11", "x'$(id)`id`"), ("198.51.100.20", "broken\nrm -rf HOSTILE"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        var everything = output + Calls + string.Concat(Sent().Select(s => s.Text)) + string.Concat(RulesSent().Select(Carried));
        foreach (var hostile in new[] { "HOSTILE", "$(id)", "`id`", "office\"", "broken", "AllowVnetInBound", "DenyAllInBound" })
            Assert.DoesNotContain(hostile, everything);
        Assert.Single(RulesSent());
        Assert.False(File.Exists(Path.Combine(_dir, "work", "HOSTILE")));
    }

    [Fact]
    public void A_source_that_cannot_be_shown_is_said_as_that()
    {
        if (!CanRun) return;

        var longName = new string('a', 61);
        var (code, output) = Setup(Page(verdict: Verdict("wide", sources: ["203.0.113.10", "$(id) HOSTILE", longName])));

        Assert.True(code == 0, output);
        Assert.Contains("(a source that cannot be shown)", output);
        Assert.Contains("203.0.113.10", output);
        Assert.DoesNotContain("HOSTILE", output);
        Assert.DoesNotContain(longName, output);
    }

    [Fact]
    public void With_no_page_on_the_machine_it_is_said_and_nothing_else_is_done()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page("page\tno"));

        Assert.True(code == 0, output);
        Assert.Matches("(?i)page[^\n]*not installed|no monitoring page", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.Empty(RulesSent());
        Assert.DoesNotContain(DecidesNow, output);
    }

    // ---- 019, M1 and L6: destination and source ports of a rule ----

    // One rule as `az network nsg show` answers it with -o tsv.
    private static string AzRule(int priority, string access, string source, string ports, string destinations = "*", string sourcePorts = "*") =>
        $"{priority}\tInbound\t{access}\tTcp\t{source}\t{ports}\t{destinations}\t{sourcePorts}\trule-{priority}";

    [Fact]
    public void The_rules_are_asked_with_their_destinations_and_source_ports_before_the_name()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page());

        Assert.True(code == 0, output);
        var asked = Assert.Single(Calls.Split('\n'), l => l.StartsWith("network nsg show ", StringComparison.Ordinal));
        var at = new[] { "sourceAddressPrefix", "destinationPortRange", "destinationAddressPrefix", "sourcePortRange", "name]" }
            .Select(word => asked.IndexOf(word, StringComparison.Ordinal)).ToList();
        Assert.All(at, i => Assert.True(i >= 0, asked));
        Assert.Equal(at.Order(), at);
        Assert.Contains("destinationAddressPrefixes", asked);
        Assert.Contains("sourcePortRanges", asked);
    }

    [Fact]
    public void The_destinations_and_source_ports_arrive_at_the_machine_as_the_eighth_and_ninth_fields()
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_RULES"] = AzRule(100, "Deny", "*", "8471", "192.0.2.10,192.0.2.11", "1024-65535");
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Equal("1\t100\tInbound\tDeny\tTcp\t*\t8471\t192.0.2.10,192.0.2.11\t1024-65535\n", Carried(Assert.Single(RulesSent())));
    }

    // An application security group as destination gives no prefix; odd characters are not sent either.
    [Theory]
    [InlineData("", "*", "?\t*")]
    [InlineData("*", "", "*\t?")]
    [InlineData("$(id)", "80;id", "?\t?")]
    public void An_empty_or_odd_destination_or_source_port_becomes_a_question_mark(string destinations, string sourcePorts, string sent)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_RULES"] = AzRule(100, "Deny", "*", "8471", destinations, sourcePorts);
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Equal($"1\t100\tInbound\tDeny\tTcp\t*\t8471\t{sent}\n", Carried(Assert.Single(RulesSent())));
    }

    // The seam between the setup's filter and the program that judges: the lines the script really writes are read.
    [Theory]
    [InlineData("192.0.2.77", "*", "everyone")]
    // A destination made of application security groups.
    [InlineData("", "*", "everyone")]
    [InlineData("*", "80", "everyone")]
    [InlineData("*", "*", "closed")]
    public void The_lines_the_setup_writes_are_judged_as_Azure_would(string destinations, string sourcePorts, string verdict)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_RULES"] = string.Join('\n',
            AzRule(100, "Deny", "*", "*", destinations, sourcePorts),
            AzRule(200, "Allow", "Internet", "8471"),
            AzRule(65500, "Deny", "*", "*"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        var lines = Carried(Assert.Single(RulesSent())).Split('\n');
        var reading = IntrusionSentinel.Core.Page.PageFirewall.Evaluate(lines, 8471);
        Assert.Equal(verdict, reading.Verdict);
        Assert.Equal(1, reading.Groups);
    }

    // ---- 019, L3: what is shown of a wide range ----

    [Fact]
    public void When_the_machine_says_that_there_is_more_than_it_shows_the_setup_says_so()
    {
        if (!CanRun) return;

        var shown = new[] { "AzureCloud" }.Concat(Enumerable.Range(1, 19).Select(i => "203.0.113." + i)).Select(s => "source\t" + s);
        var verdict = string.Join('\n', new[] { "verdict\twide", "groups\t1", "sources\t20", "network\tyes", "more\tyes", "unread\tno" }.Concat(shown));
        var (code, output) = Setup(Page(verdict: verdict));

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is open to a wide range (AzureCloud, 203.0.113.1, ", output);
        Assert.Contains("203.0.113.19, and more): look at the rule again.", output);
    }

    [Fact]
    public void A_wide_range_with_no_source_to_show_is_said_as_a_rule_that_could_not_be_read()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(verdict: Verdict("wide")));

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is open to a wide range (a rule that could not be read): look at the rule again.", output);
    }

    // ---- 019, L4 and L5: what the machine confirms, and machines that are not as expected ----

    private const string Unconfirmed = "Who may open the page: the firewall of Azure should NOT decide, and the machine did not confirm the change.";

    // AC-005: the state the machine says afterwards is what confirms; a sentence is not (decision D6).
    [Theory]
    [InlineData(TurnedOnSaid)]
    [InlineData("")]
    [InlineData("xrc-page: the machine's own list does not decide alone yet: see the line above.\nreason\twrite")]
    // The reassuring sentence of the give-back itself, with a state that says otherwise.
    [InlineData(GivenBackSaid)]
    public void A_machine_that_does_not_confirm_that_its_list_decides_is_not_said_to_have_it(string answer)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "cloud", by: "setup"), Verdict("everyone"));
        env["STUB_UNLOCKED"] = answer.Length == 0 ? "" : answer + "\n" + State("cloud", "cloud", "setup");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(GivenBack());
        Assert.Contains("NOTE: the machine did not confirm that its own list decides again", output);
        Assert.Contains(Unconfirmed, output);
        Assert.DoesNotContain(NoLonger, output);
    }

    [Theory]
    [InlineData("reason\tazure", "the machine does not answer as a machine of Azure")]
    [InlineData("reason\tanother", "the machine does not answer as the machine sentinel-01")]
    [InlineData("reason\tcontainer", "Intrusion Sentinel runs in a container there, and the machine's own list decides")]
    // A sentence with no reason word gives no reason: no sentence is read (decision D6).
    [InlineData("xrc-page: this machine does not answer as a machine of Azure. Nothing changed.", "the machine did not confirm the change")]
    public void A_machine_that_does_not_confirm_the_firewall_of_Azure_is_said_with_a_fixed_reason(string answer, string why)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_LOCKED"] = answer + "\n" + State("none", "none", "-");
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Contains(NotSetToDecide + $"  why: {why}.\n", output);
        Assert.DoesNotContain(DecidesNow, output);
        Assert.Contains("The Teams channel is set.", output);
    }

    private const string NotSetToDecide = "Who may open the page: the firewall of Azure was not set to decide; the machine's own list goes on deciding.\n";

    // The reason word of the machine is said as what it is, with what to do about it.
    [Theory]
    [InlineData("refused", "  why: nginx refuses its configuration on the machine.", "  what to do: correct the configuration of nginx on the machine, then start this setup again.")]
    [InlineData("write", "  why: a file could not be written on the machine.", "  what to do: start this setup again.")]
    [InlineData("password", "  why: people sign in with a password on the machine, and the port is open to everyone.", "  what to do: start this setup again.")]
    public void A_lock_azure_the_machine_did_not_do_names_the_machine_s_reason(string reason, string why, string todo)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_LOCKED"] = WithReason(reason, State("none", "none", "-"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Contains(NotSetToDecide + why + "\n" + todo + "\n", output);
    }

    // T044: a page of an older version does not read the marker. The word is the one the machine itself gives there.
    [Fact]
    public void A_page_of_an_older_version_is_said_with_the_installer_as_what_to_do()
    {
        if (!CanRun) return;

        var reason = IntrusionSentinel.Core.Tests.Page.PageLockScriptTests.ReasonOnAnOlderSite();
        Assert.True(reason.Length > 0, "xrc-page lock azure gives no reason word on a site of an older version");
        var env = Page(PageState(), Verdict("some", sources: Offices));
        env["STUB_LOCKED"] = WithReason(reason, State("none", "none", "-"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        var said = Step(output);
        Assert.Contains(NotSetToDecide, said);
        Assert.Contains("install.sh", said);
        Assert.DoesNotContain("  what to do: start this setup again.\n", said);
        Assert.DoesNotContain(DecidesNow, output);
    }

    // T052: the machine's reason cannot tell an older site from a line changed by hand.
    [Fact]
    public void The_reason_site_names_an_older_version_only_beside_a_line_changed_by_hand()
    {
        if (!CanRun) return;

        var env = Page(PageState(), Verdict("some", sources: Offices));
        env["STUB_LOCKED"] = WithReason("site", State("none", "none", "-"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        var said = Step(output);
        Assert.Contains("by hand", said);
        Assert.All(said.Split('\n').Where(l => l.Contains("older version", StringComparison.Ordinal)), l => Assert.Contains("by hand", l));
        Assert.Contains("sudo ./install.sh, without --no-dashboard", said);
    }

    // T044 on the machine as it really is: its state script has no allow.conf to count, and the step still has to reach the
    // refusal of the machine and name the installer.
    [Fact]
    public void A_real_older_site_with_no_allow_conf_reaches_lock_azure_and_names_the_installer()
    {
        if (!CanRun) return;

        var reason = IntrusionSentinel.Core.Tests.Page.PageLockScriptTests.ReasonOnAnOlderSite();
        Assert.True(reason.Length > 0, "xrc-page lock azure gives no reason word on a site of an older version");
        var env = Page(PageStateOnAMachine(State("none", "none", "-"), olderSite: true), Verdict("some", sources: Offices));
        env["STUB_LOCKED"] = WithReason(reason, State("none", "none", "-"));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        var said = Step(output);
        Assert.True(TurnedOn().Count == 1, said);
        Assert.Contains(NotSetToDecide, said);
        Assert.Contains("install.sh", said);
        Assert.DoesNotContain("  what to do: start this setup again.\n", said);
        Assert.DoesNotContain(DecidesNow, output);
    }

    // A person chose while the setup was judging Azure: the choice is kept, and nothing is presented as a failure.
    [Fact]
    public void A_lock_azure_refused_over_a_person_s_choice_says_only_that_it_is_kept()
    {
        if (!CanRun) return;

        var env = Page(PageState(signin: "entra"), Verdict("everyone"));
        env["STUB_LOCKED"] = WithReason("person", State("list", "list", "person"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Equal(Kept, Step(output).TrimEnd('\n'));
        // The whole output: a NOTE goes to standard error, which the text of the step does not hold.
        Assert.DoesNotContain("NOTE:", output);
    }

    // With the answer lost, which lock answers is not known: the state read before the change says nothing of it.
    [Theory]
    [InlineData("none", "-")]
    [InlineData("off", "setup")]
    [InlineData("cloud", "setup")]
    public void A_lock_azure_the_machine_answers_nothing_about_names_no_lock(string state, string by)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: state, by: by));
        env["STUB_LOCKED"] = "";
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Equal("Who may open the page: the machine did not answer after the change was sent, so it is not known which lock answers now.\n" +
                     "  what to do: start this setup again.", Step(output).TrimEnd('\n'));
        Assert.Contains("The Teams channel is set.", output);
    }

    private const string StillOpenToEveryone =
        "NOTE: port 8471 is open to everyone in the network security group: keep the Microsoft Entra ID sign-in on, or narrow the rule.";

    // The reading is not stored when lock azure fails, so a port open to everyone has to be said.
    [Theory]
    [InlineData("refused", "none")]
    [InlineData("write", "none")]
    [InlineData("unconfirmed", "pending")]
    [InlineData(null, null)]
    [InlineData("refused", "cloud")]
    // A person's choice ends the NOTE only when the machine says that its list decides.
    [InlineData("person", "pending")]
    [InlineData("azure", "none")]
    [InlineData("another", "none")]
    [InlineData("container", "none")]
    public void A_lock_azure_that_fails_over_a_port_open_to_everyone_says_so(string? reason, string? after)
    {
        if (!CanRun) return;

        var env = Page(PageState(signin: "entra"), Verdict("everyone"));
        var by = reason == "person" ? "person" : after == "cloud" ? "setup" : "-";
        env["STUB_LOCKED"] = after is null ? "" : WithReason(reason, State(after, ChoiceOf(after, by), by));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Contains(StillOpenToEveryone + "\n", output);
    }

    // The sign-in became a password one after the setup read it: there is nothing to keep on, it has to be turned on.
    [Theory]
    [InlineData("none")]
    [InlineData("pending")]
    public void A_lock_azure_refused_for_the_password_sign_in_over_an_open_port_says_to_turn_Entra_on(string after)
    {
        if (!CanRun) return;

        var env = Page(PageState(signin: "entra"), Verdict("everyone"));
        env["STUB_LOCKED"] = WithReason("password", State(after, "none", "-"));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Contains("NOTE: port 8471 is open to everyone in the network security group: turn the Microsoft Entra ID sign-in on, or narrow the rule.\n", output);
        Assert.DoesNotContain("keep the Microsoft Entra ID sign-in on", output);
    }

    [Theory]
    [InlineData("some", "none")]
    [InlineData("everyone", "cloud")]
    public void The_note_of_a_failed_lock_azure_over_an_open_port_is_said_only_then(string verdict, string after)
    {
        if (!CanRun) return;

        var env = Page(PageState(signin: "entra"), Verdict(verdict));
        env["STUB_LOCKED"] = after == "cloud" ? State("cloud", "cloud", "setup") : WithReason("refused", State(after, "none", "-"));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.DoesNotContain(StillOpenToEveryone, output);
    }

    [Theory]
    [InlineData("STUB_NIC", CardId + "\n" + CardId + "2")]
    [InlineData("STUB_SUBNET", SubnetId + "\n" + SubnetId + "2")]
    public void A_machine_with_two_cards_or_two_subnets_is_not_judged_and_nothing_changes(string name, string value)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "cloud", by: "setup"), Verdict("everyone"));
        env[name] = value;
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("Who may open the page: the firewall of Azure could not be read or judged, so nothing changes: the firewall of Azure goes on deciding, as before.", output);
        Assert.Empty(RulesSent());
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
    }

    // L9: the machine reads its own vmId; the setup sends none.
    [Fact]
    public void The_setup_sends_no_identifier_of_its_own_beside_the_machine_s_name()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page());

        Assert.True(code == 0, output);
        Assert.DoesNotContain("vmid", Assert.Single(TurnedOn()), StringComparison.OrdinalIgnoreCase);
    }

    // ---- 019, L1 and M2: chosen but not in force ("off"), and open with nothing to decide it ("open") ----

    private const string ListGoesOn = "the machine's own list goes on deciding";

    [Fact]
    public void Where_the_mode_is_not_in_force_a_failed_read_says_that_the_list_goes_on_deciding()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "off"));
        env["STUB_FAIL"] = "nsg";
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains($"Who may open the page: the firewall of Azure could not be read or judged, so nothing changes: {ListGoesOn}.", output);
        Assert.DoesNotContain("goes on deciding, as before", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
    }

    [Fact]
    public void Where_the_mode_is_not_in_force_an_unconfirmed_change_says_that_the_list_goes_on_deciding()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "off"));
        env["STUB_LOCKED"] = "reason\tazure\n" + State("off", "cloud", "setup");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains($"Who may open the page: the firewall of Azure was not set to decide; {ListGoesOn}.", output);
    }

    [Fact]
    public void Where_the_mode_is_not_in_force_a_good_reading_turns_it_on_again()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: "off")), existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.Empty(GivenBack());
    }

    // The choice is still recorded: left there, a later start would put it in force over a port open to everyone.
    [Theory]
    [InlineData("everyone", 1)]
    [InlineData("none", 0)]
    public void Where_the_mode_is_not_in_force_a_firewall_that_refuses_nobody_takes_the_choice_back(string verdict, int groups)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: "off"), Verdict(verdict, groups)), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("lock machine --for-setup", Unquoted(Assert.Single(GivenBack())));
        Assert.Empty(TurnedOn());
    }

    private int SentAt(string command) => Sent().FindIndex(s => System.Text.RegularExpressions.Regex.IsMatch(s.Text, "xrc-page\"? lock " + command));

    // An open page is closed by `lock verify`, which never writes the record; what follows is judged from the state.
    [Theory]
    [InlineData("setup", "list", "list", "setup")]
    [InlineData("-", "none", "none", "-")]
    public void An_open_page_is_closed_first_and_then_set_as_one_with_no_choice(string by, string after, string choice, string byAfter)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: by));
        env["STUB_VERIFIED"] = State(after, choice, byAfter);
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Single(TurnedOn());
        Assert.True(SentAt("verify") < SentAt("azure"), "closed first");
        Assert.Contains(ClosedNow, output);
        Assert.Contains(DecidesNow, output);
    }

    [Fact]
    public void An_open_page_where_a_person_chose_the_list_is_closed_as_that_person_s_choice_and_kept()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: "person"));
        env["STUB_VERIFIED"] = State("list", "list", "person");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Contains(ClosedNow, output);
        Assert.Contains("Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept.", output);
        Assert.Empty(TurnedOn());
    }

    [Theory]
    [InlineData("setup", "open")]
    [InlineData("person", "open")]
    [InlineData("setup", "pending")]
    [InlineData("person", "pending")]
    [InlineData("setup", "")]
    public void An_open_page_the_machine_does_not_confirm_closed_stops_the_step(string by, string after)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: by));
        env["STUB_VERIFIED"] = after.Length == 0 ? "" : State(after, "list", by);
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Empty(TurnedOn());
        Assert.DoesNotContain(DecidesNow, output);
        Assert.DoesNotContain("It is kept.", output);
        Assert.DoesNotContain("It is closed now", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    // The closed sentence is for a state of the list only.
    [Theory]
    [InlineData("cloud")]
    [InlineData("off")]
    public void The_page_is_not_said_closed_to_the_list_when_the_state_afterwards_is_another(string after)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: "setup"));
        env["STUB_VERIFIED"] = State(after, "cloud", "setup");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.DoesNotContain("It is closed now", output);
    }

    [Fact]
    public void An_open_page_is_closed_also_when_the_firewall_cannot_be_read()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: "setup"));
        env["STUB_FAIL"] = "nsg";
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        // The setup closed the page: it then does not say that nothing changes.
        Assert.Contains(ClosedNow, output);
        Assert.DoesNotContain("nothing changes", output);
        Assert.Contains(ListGoesOn, output);
        Assert.Empty(TurnedOn());
    }

    [Fact]
    public void An_open_page_closed_and_then_read_open_to_everyone_stays_closed()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: "open", by: "setup"), Verdict("everyone")), existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Contains(DoesNot, output);
        Assert.Empty(TurnedOn());
    }

    // ---- 019, third round: the mark says only that nginx may not have what is on disk; the record says who chose ----

    private const string ClosedNow = "the page could answer every address, with nothing that decided it. It is closed now: the machine's own list decides again.";
    private const string Pending = "lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify";
    private const string EveryAddress = "lock: every address reaches the sign-in, and no choice of the firewall of Azure is recorded. To close it: sudo xrc-page lock verify";
    private const string NginxRefuses = "WARNING: nginx refuses its configuration, or did not reload: until it does, the page answers as before. See: sudo nginx -t";

    // The text of page-state.sh, as setup.sh sends it, run against a folder that stands for the machine: `lock state` of
    // its xrc-page prints the words given, and any other command of it prints the sentence given.
    // With olderSite, the machine of release 0.22.x: the list inline in the site, and no file allow.conf beside it. Both
    // sites include their key from the folder of the list. listInclude writes the include of the list, {0} being its
    // folder; the list holds one entry beyond the default. listFile says whether allow.conf is there, when that is not
    // what olderSite says.
    private string PageStateOnAMachine(string words, string sentence = EveryAddress, bool olderSite = false, string listInclude = "include {0}/allow.conf;", bool? listFile = null)
    {
        var root = Path.Combine(_dir, "host");
        var setup = File.ReadAllText(Script).Replace("\r", "", StringComparison.Ordinal);
        const string opens = "<<'PAGE'\n";
        var start = setup.IndexOf(opens, StringComparison.Ordinal);
        var end = start < 0 ? -1 : setup.IndexOf("\nPAGE\n", start, StringComparison.Ordinal);
        Assert.True(end > start, "setup.sh writes the state script between <<'PAGE' and PAGE");

        void Put(string path, string text)
        {
            var file = Path.Combine(root, path);
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, text);
        }

        var folder = root + "/etc/nginx/sentinel-dashboard";
        Put("etc/nginx/sites-available/sentinel-dashboard", olderSite
            ? $"server {{\n    listen 8471 ssl;\n    include {folder}/key.conf;\n    # include {folder}/allow.conf;\n" +
              "    allow 127.0.0.1;\n    allow ::1;\n    allow 192.0.2.1;\n    deny all;\n}\n"
            : $"    listen 8471 ssl;\n    include {folder}/key.conf;\n    {listInclude.Replace("{0}", folder, StringComparison.Ordinal)}\n");
        // The folder is there on both: it holds the certificate.
        Put("etc/nginx/sentinel-dashboard/tls.crt", "");
        if (listFile ?? !olderSite) Put("etc/nginx/sentinel-dashboard/allow.conf", "allow 127.0.0.1;\nallow ::1;\nallow 192.0.2.1;\nallow 203.0.113.10;\n");
        Put("usr/local/lib/intrusion-sentinel/page-network.sh", "DASHBOARD_FIRST_ALLOW=\"192.0.2.1\"\n");
        Put("usr/local/sbin/words", words + "\n");
        Put("usr/local/sbin/said", sentence + "\n");
        var here = Path.Combine(root, "usr/local/sbin");
        Put("usr/local/sbin/xrc-page", $"#!/bin/sh\nif [ \"$*\" = \"lock state\" ]; then cat '{here}/words'; else cat '{here}/said'; fi\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Path.Combine(root, "usr/local/sbin/xrc-page"), UnixFileMode.UserRead | UnixFileMode.UserExecute | UnixFileMode.UserWrite);
        var script = setup[(start + opens.Length)..(end + 1)]
            .Replace("/etc/", root + "/etc/", StringComparison.Ordinal)
            .Replace("/usr/local/", root + "/usr/local/", StringComparison.Ordinal);
        Put("page-state.sh", script);

        var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [Path.Combine(root, "page-state.sh")]) { RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = System.Diagnostics.Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, stdout.Result + stderr);
        return stdout.Result.TrimEnd('\n');
    }

    // D6: the three words are copied as they are, whatever the sentence of `lock` says.
    [Theory]
    [InlineData("pending", "cloud", "person", EveryAddress)]
    [InlineData("open", "list", "person", Pending)]
    [InlineData("cloud", "cloud", "setup", EveryAddress)]
    [InlineData("off", "cloud", "setup", EveryAddress)]
    [InlineData("list", "list", "setup", EveryAddress)]
    [InlineData("none", "none", "-", EveryAddress)]
    [InlineData("none", "unreadable", "-", EveryAddress)]
    public void The_state_script_copies_the_three_words_of_lock_state(string state, string choice, string by, string sentence)
    {
        if (!CanRun) return;

        var lines = PageStateOnAMachine(State(state, choice, by), sentence).Split('\n');

        Assert.Equal(["page\tyes", "port\t8471", "signin\tpassword"], lines.Take(3));
        Assert.Contains("extra\t1", lines);
        Assert.Contains("state\t" + state, lines);
        Assert.Contains("choice\t" + choice, lines);
        Assert.Contains("by\t" + by, lines);
        Assert.Single(lines, l => l.StartsWith("by\t", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, l => l.StartsWith("lock\t", StringComparison.Ordinal));
    }

    // T048: the file of the list is counted when it is there, however the site includes it: no match on the site's text.
    [Theory]
    [InlineData("include {0}/allow.conf;")]
    [InlineData("include  {0}/allow.conf;")]
    [InlineData("include \"{0}/allow.conf\";")]
    [InlineData("include {0}/allow*.conf;")]
    [InlineData("include sentinel-dashboard/allow.conf;")]
    [InlineData("include {0}/./allow.conf;")]
    [InlineData("include {0}/*.conf;")]
    [InlineData("include {0}/allowed-partners.conf;")]
    [InlineData("include {0}/key.conf;")]
    public void The_state_script_counts_the_list_whenever_its_file_is_there(string include)
    {
        if (!CanRun) return;

        var lines = PageStateOnAMachine(State("list", "list", "setup"), listInclude: include).Split('\n');

        Assert.Single(lines, l => l.StartsWith("extra\t", StringComparison.Ordinal));
        Assert.Contains("extra\t1", lines);
    }

    [Theory]
    [InlineData("include {0}/allow.conf;")]
    [InlineData("include sentinel-dashboard/allow.conf;")]
    public void The_state_script_sends_zero_when_there_is_no_file_of_the_list(string include)
    {
        if (!CanRun) return;

        var lines = PageStateOnAMachine(State("list", "list", "setup"), listInclude: include, listFile: false).Split('\n');

        Assert.Single(lines, l => l.StartsWith("extra\t", StringComparison.Ordinal));
        Assert.Contains("extra\t0", lines);
    }

    [Fact]
    public void The_state_script_counts_nothing_on_a_site_of_an_older_version()
    {
        if (!CanRun) return;

        var lines = PageStateOnAMachine(State("none", "none", "-"), olderSite: true).Split('\n');

        Assert.Single(lines, l => l.StartsWith("extra\t", StringComparison.Ordinal));
        Assert.Contains("extra\t0", lines);
    }

    // L1, script on script: the marker is there beside a person's recorded list.
    [Fact]
    public void A_marker_beside_a_person_s_recorded_list_is_closed_by_the_setup_as_that_person_s_choice()
    {
        if (!CanRun) return;

        var env = Page(PageStateOnAMachine(State("open", "list", "person")));
        env["STUB_VERIFIED"] = State("list", "list", "person");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Empty(TurnedOn());
    }

    // L4 and L5: closing needs only the lock; what else the machine did not say does not leave the page open.
    [Theory]
    [InlineData("port", "setup")]
    [InlineData("port", "person")]
    [InlineData("extra", "setup")]
    [InlineData("signin", "-")]
    public void An_open_page_is_closed_and_said_also_when_something_else_of_the_page_is_missing(string missing, string by)
    {
        if (!CanRun) return;

        var state = string.Join('\n', PageState(chosen: "open", by: by).Split('\n').Where(l => !l.StartsWith(missing + "\t", StringComparison.Ordinal)));
        var env = Page(state);
        env["STUB_VERIFIED"] = State(by == "-" ? "none" : "list", by == "-" ? "none" : "list", by);
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Contains(ClosedNow, output);
        Assert.DoesNotContain("nothing changes", output);
        Assert.Empty(TurnedOn());
    }

    // L5: "start this setup again" alone does not help where nginx refuses. Said for the reason word `refused`.
    [Theory]
    [InlineData("open", "setup")]
    [InlineData("open", "person")]
    [InlineData("cloud", "setup")]
    public void When_nginx_refuses_on_the_machine_the_setup_says_so_and_names_no_command(string chosen, string by)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: chosen, by: by), Verdict("everyone"));
        var answer = NginxRefuses + "\n" + Pending + "\nreason\trefused\n" + State("pending", "list", by);
        env["STUB_UNLOCKED"] = answer;
        env["STUB_VERIFIED"] = answer;
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        var line = Assert.Single(output.Split('\n'), l => l.Contains("nginx refuses its configuration on the machine", StringComparison.Ordinal));
        Assert.Equal(WhyRefused, line);
        Assert.DoesNotContain("xrc-page", line);
        Assert.DoesNotContain("sudo", line);
        Assert.DoesNotContain("It is closed now", output);
        Assert.Empty(TurnedOn());
    }

    // The machine's warning alone, without the reason word, is not read (decision D6).
    [Fact]
    public void When_the_machine_says_nothing_of_nginx_the_setup_does_not_either()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "open", by: "setup"));
        env["STUB_VERIFIED"] = NginxRefuses + "\n" + State("pending", "list", "setup");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.DoesNotContain("nginx refuses", output);
        Assert.Contains(WhyUnconfirmed + "\n", output);
    }

    // ---- 019, the table of decision D6: every reader takes the state from the words ----

    private const string StillPendingSaid = "Who may open the page: nginx on the machine has not taken the last change, so it is not known which lock answers now. Nothing else was changed.";
    private const string WhyRefused = "  why: nginx refuses its configuration on the machine: starting this setup again does not help until that is corrected.";
    private const string WhyUnconfirmed = "  why: nginx did not confirm the reload on the machine: start this setup again.";
    private const string TakenNow = "Who may open the page: a change that nginx had not taken is in force now.";
    private const string Kept = "Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept.";

    // What the step "Who may open the page" says, up to the next step.
    private static string Step(string output)
    {
        var start = output.IndexOf("\n== Who may open the page\n", StringComparison.Ordinal);
        Assert.True(start >= 0, output);
        var end = output.IndexOf("\n== ", start + 5, StringComparison.Ordinal);
        return output[(start + "\n== Who may open the page\n".Length)..(end < 0 ? output.Length : end)];
    }

    private const string WhyWrite = "  why: a file could not be written or removed on the machine: start this setup again.";
    private const string GiveBackPendingSaid = "Who may open the page: nginx on the machine has not taken the last change, so it is not known which lock answers now. The choice recorded on the machine is now its own list, no longer the firewall of Azure.";

    // While the state is pending nothing says that a lock decides or is in force.
    private static void SaysStillPending(string output, string why, string first = StillPendingSaid)
    {
        Assert.Contains(first + "\n" + why + "\n", output);
        Assert.DoesNotContain("goes on deciding", output);
        Assert.DoesNotContain("decides", Step(output), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("in force", Step(output), StringComparison.OrdinalIgnoreCase);
    }

    private static string WithReason(string? reason, string words) => reason is null ? words : $"reason\t{reason}\n{words}";

    [Theory]
    [InlineData("cloud", "person", "refused", WhyRefused)]
    [InlineData("cloud", "setup", "unconfirmed", WhyUnconfirmed)]
    [InlineData("list", "person", null, WhyUnconfirmed)]
    [InlineData("list", "setup", "refused", WhyRefused)]
    [InlineData("none", "-", "unconfirmed", WhyUnconfirmed)]
    [InlineData("cloud", "person", "unconfirmed", WhyUnconfirmed)]
    [InlineData("cloud", "person", null, WhyUnconfirmed)]
    [InlineData("cloud", "setup", "write", WhyWrite)]
    public void A_change_still_pending_after_lock_verify_stops_the_step_and_names_no_lock(string choice, string by, string? reason, string why)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "pending", by: by, choice: choice));
        // The sentences of the machine do not count: one reassures.
        env["STUB_VERIFIED"] = "lock: in force\n" + WithReason(reason, State("pending", choice, by));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Empty(TurnedOn());
        Assert.Empty(RulesSent());
        SaysStillPending(output, why);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void A_pending_change_the_machine_answers_nothing_about_changes_nothing_else()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "pending", by: "person", choice: "cloud"));
        env["STUB_VERIFIED"] = "";
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Empty(TurnedOn());
        Assert.DoesNotContain(TakenNow, output);
    }

    // FR-006: the firewall read in this run is kept by the machine, also after a pending change was taken.
    [Theory]
    [InlineData("some", "password")]
    [InlineData("everyone", "entra")]
    public void A_pending_change_over_a_person_s_choice_of_Azure_is_taken_and_the_reading_just_made_is_sent(string verdict, string signin)
    {
        if (!CanRun) return;

        var env = Page(PageState(signin: signin, chosen: "pending", by: "person", choice: "cloud"), Verdict(verdict, sources: Offices));
        env["STUB_VERIFIED"] = "lock: in force\n" + State("cloud", "cloud", "person");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(TakenNow + "\n", output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        Assert.Contains($"--verdict {verdict} ", Unquoted(Assert.Single(TurnedOn())));
        Assert.True(SentAt("verify") < SentAt("azure"), "the change first");
        Assert.Single(RulesSent());
        Assert.DoesNotContain(NoLonger, output);
        Assert.DoesNotContain("It is closed now", output);
    }

    [Theory]
    [InlineData("cloud", "cloud", "setup", DecidesNow)]
    [InlineData("list", "list", "person", Kept)]
    [InlineData("list", "list", "setup", DecidesNow)]
    [InlineData("none", "none", "-", DecidesNow)]
    public void A_pending_change_that_is_taken_is_said_and_the_step_goes_on_with_the_new_state(string state, string choice, string by, string? then)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "pending", by: by, choice: choice));
        env["STUB_VERIFIED"] = State(state, choice, by);
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(TakenNow + "\n", output);
        Assert.Single(Verified());
        Assert.Empty(GivenBack());
        if (then is not null) Assert.Contains(then, output);
        if (then == Kept) Assert.Empty(TurnedOn());
        else if (then == DecidesNow) Assert.Single(TurnedOn());
        Assert.DoesNotContain(StillPendingSaid, output);
    }

    [Fact]
    public void A_pending_change_taken_over_Azure_open_to_everyone_with_a_password_is_then_given_back()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "pending", by: "person", choice: "cloud"), Verdict("everyone"));
        env["STUB_VERIFIED"] = State("cloud", "cloud", "person");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(TakenNow + "\n", output);
        Assert.Contains("lock machine --for-setup", Unquoted(Assert.Single(GivenBack())));
        Assert.True(SentAt("verify") < SentAt("machine"), "the change first");
        Assert.Contains(NoLonger, output);
    }

    [Theory]
    [InlineData("cloud", "setup", "the firewall of Azure goes on deciding, as before")]
    [InlineData("cloud", "person", "the firewall of Azure goes on deciding, as before")]
    [InlineData("off", "setup", ListGoesOn)]
    [InlineData("off", "person", ListGoesOn)]
    public void A_choice_of_Azure_is_left_as_recorded_when_Azure_cannot_be_read(string state, string by, string stays)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: state, by: by));
        env["STUB_FAIL"] = "nsg";
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains($"Who may open the page: the firewall of Azure could not be read or judged, so nothing changes: {stays}.", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.Empty(Verified());
    }

    [Theory]
    [InlineData("cloud", "person", "everyone", "password", 1)]
    [InlineData("off", "person", "everyone", "password", 1)]
    [InlineData("cloud", "person", "none", "password", 1)]
    [InlineData("cloud", "setup", "none", "entra", 1)]
    [InlineData("cloud", "setup", "everyone", "entra", 0)]
    [InlineData("off", "setup", "everyone", "entra", 0)]
    [InlineData("cloud", "setup", "wide", "password", 0)]
    public void A_choice_of_Azure_is_given_back_only_after_an_unsafe_reading(string state, string by, string verdict, string signin, int givenBack)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(signin: signin, chosen: state, by: by), Verdict(verdict, verdict == "none" ? 0 : 1)), existing: true);

        Assert.True(code == 0, output);
        // Azure is judged in every case.
        Assert.Single(RulesSent());
        Assert.Equal(givenBack, GivenBack().Count);
        Assert.All(GivenBack(), s => Assert.Contains("lock machine --for-setup", Unquoted(s)));
        if (givenBack == 1) Assert.Contains("why: ", Step(output));
    }

    // D6: the state words and the reason word decide, whatever the sentence beside them.
    [Theory]
    [InlineData(TurnedOnSaid, null, "list", false)]
    [InlineData(TurnedOnSaid, "refused", "cloud", false)]
    [InlineData("xrc-page: nginx refuses its configuration, and does not answer as a machine of Azure.", null, "cloud", true)]
    [InlineData("", null, "cloud", true)]
    public void Whether_Azure_now_decides_is_judged_from_the_words(string sentence, string? reason, string after, bool decides)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_LOCKED"] = sentence + "\n" + WithReason(reason, State(after, ChoiceOf(after, "setup"), "setup"));
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        if (decides) Assert.Contains(DecidesNow, output);
        else
        {
            Assert.DoesNotContain(DecidesNow, output);
            Assert.Contains("Who may open the page: the firewall of Azure was not set to decide; ", output);
        }
    }

    [Theory]
    [InlineData("cloud; rm -rf /")]
    [InlineData("CLOUD")]
    public void A_state_word_outside_the_pattern_after_a_command_confirms_nothing(string word)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_LOCKED"] = TurnedOnSaid + "\n" + State(word, "cloud", "setup");
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        Assert.DoesNotContain(DecidesNow, output);
        Assert.DoesNotContain("rm -rf", output);
    }

    [Theory]
    [InlineData("state\topen; id\nchoice\tnone\nby\t-")]
    [InlineData("state\tlist\nchoice\tlist; id\nby\tsetup")]
    [InlineData("state\tlist\nchoice\tlist\nby\troot")]
    [InlineData("state\tlist\nstate\topen\nchoice\tlist\nby\tsetup")]
    [InlineData("choice\tlist\nby\tsetup")]
    public void A_state_of_the_page_outside_the_pattern_is_not_taken(string words)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page("page\tyes\nport\t8471\nsignin\tpassword\nextra\t0\n" + words), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("what the machine says of the page was not understood", output);
        Assert.Empty(TurnedOn());
        Assert.Empty(GivenBack());
        Assert.Empty(Verified());
        Assert.Empty(RulesSent());
    }

    // D6, last row: a command after which the change is still pending.
    // No row "none" with "refused": the machine removes its own mark then, so that state is not pending.
    [Theory]
    [InlineData("none", "-", "unconfirmed", WhyUnconfirmed)]
    [InlineData("cloud", "setup", null, WhyUnconfirmed)]
    [InlineData("off", "setup", "unconfirmed", WhyUnconfirmed)]
    public void A_lock_azure_that_leaves_the_change_pending_names_no_lock(string state, string by, string? reason, string why)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: state, by: by));
        env["STUB_LOCKED"] = TurnedOnSaid + "\n" + WithReason(reason, State("pending", ChoiceOf(state, by), by));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(TurnedOn());
        SaysStillPending(output, why);
    }

    // FR-007: a give-back left pending still says why the choice was changed, and what to change.
    [Theory]
    [InlineData("cloud", "setup", "refused", WhyRefused, "everyone")]
    [InlineData("cloud", "person", "unconfirmed", WhyUnconfirmed, "everyone")]
    [InlineData("off", "setup", null, WhyUnconfirmed, "everyone")]
    [InlineData("cloud", "person", "refused", WhyRefused, "none")]
    [InlineData("cloud", "setup", "write", WhyWrite, "everyone")]
    public void A_give_back_that_leaves_the_change_pending_names_no_lock(string state, string by, string? reason, string why, string verdict)
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: state, by: by), Verdict(verdict, verdict == "none" ? 0 : 1));
        env["STUB_UNLOCKED"] = GivenBackSaid + "\n" + WithReason(reason, State("pending", "list", "setup"));
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Single(GivenBack());
        Assert.Empty(TurnedOn());
        var changed = verdict == "none"
            ? "  why the choice was changed: no network security group stands in front of the machine: nothing in Azure refuses anyone.\n" +
              "  what to do: put a network security group on the machine's subnet or network card. Then start this setup again."
            : "  why the choice was changed: port 8471 is open to everyone in the network security group, and people sign in with a password kept on the machine.\n" +
              "  what to do: narrow the rule for port 8471 in Azure to your addresses, or turn the Microsoft Entra ID sign-in on. Then start this setup again.";
        SaysStillPending(output, why + "\n" + changed, GiveBackPendingSaid);
        Assert.DoesNotContain("Nothing else was changed", output);
    }

    [Fact]
    public void A_give_back_the_state_confirms_needs_no_sentence()
    {
        if (!CanRun) return;

        var env = Page(PageState(chosen: "cloud", by: "setup"), Verdict("everyone"));
        env["STUB_UNLOCKED"] = State("list", "list", "setup");
        var (code, output) = Setup(env, existing: true);

        Assert.True(code == 0, output);
        Assert.Contains(NoLonger, output);
        Assert.DoesNotContain(Unconfirmed, output);
    }

    // D6: every command the setup sends is followed, in the same script, by the question of the state.
    [Theory]
    [InlineData("none", "-", "some", "azure")]
    [InlineData("cloud", "setup", "everyone", "machine")]
    [InlineData("open", "setup", "some", "verify")]
    [InlineData("pending", "setup", "some", "verify")]
    public void Every_command_of_the_lock_is_followed_in_its_script_by_lock_state(string state, string by, string verdict, string command)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: state, by: by), Verdict(verdict)), existing: true);

        Assert.True(code == 0, output);
        Assert.NotEmpty(Of(command));
        Assert.All(Of("(azure|machine|verify)"), s => Assert.Matches("(?s)xrc-page lock (azure|machine|verify)\\b.*xrc-page lock state\\b", Unquoted(s)));
    }

    // D7: the setup has its own form of the give-back; `--by` is a person's.
    [Theory]
    [InlineData("cloud", "setup")]
    [InlineData("cloud", "person")]
    [InlineData("off", "setup")]
    [InlineData("off", "person")]
    public void The_setup_gives_the_decision_back_only_in_its_own_form(string state, string by)
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(PageState(chosen: state, by: by), Verdict("everyone")), existing: true);

        Assert.True(code == 0, output);
        Assert.Contains("xrc-page lock machine --for-setup", Unquoted(Assert.Single(GivenBack())));
        Assert.All(Sent(), s => Assert.DoesNotContain("--by", s.Text));
    }

    // D9, from the rules Azure answers to the line a person reads: the program judges what the setup sends it.
    [Theory]
    // A rule that refuses, from a source that cannot be read.
    [InlineData("Deny", "Tcp", "$(id)", "8471")]
    // A rule that lets in, with a protocol or ports that cannot be read.
    [InlineData("Allow", "Sctp", "203.0.113.10", "8471")]
    [InlineData("Allow", "Tcp", "203.0.113.10", "")]
    public void A_rule_the_program_does_not_understand_is_named_beside_the_sources(string access, string protocol, string source, string ports)
    {
        if (!CanRun) return;

        var env = Page();
        env["STUB_RULES"] = string.Join('\n',
            AzRule(90, access, source, ports).Replace("\tTcp\t", $"\t{protocol}\t", StringComparison.Ordinal),
            AzRule(100, "Allow", "203.0.113.10", "8471"),
            AzRule(65500, "Deny", "*", "*"));
        var (first, sentTo) = Setup(env);
        Assert.True(first == 0, sentTo);

        var rules = Path.Combine(_dir, "sent-rules");
        File.WriteAllText(rules, Carried(Assert.Single(RulesSent())));
        var judged = new StringWriter();
        Assert.Equal(0, IntrusionSentinel.Server.Page.PageCommand.Run(["firewall", "--rules", rules, "--port", "8471"],
            new StringReader(""), judged, new StringWriter(), (_, _) => Task.FromResult<string?>(null)));
        env["STUB_VERDICT"] = judged.ToString().ReplaceLineEndings("\n").TrimEnd('\n');
        var (code, output) = Setup(env);

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is open to a wide range (203.0.113.10 and a rule that could not be read): look at the rule again.", output);
    }

    // L6: an unreadable rule is named beside the sources that can be shown.
    [Theory]
    [InlineData("yes", "(203.0.113.10 and a rule that could not be read)")]
    [InlineData("no", "(203.0.113.10)")]
    public void A_rule_that_could_not_be_read_is_named_beside_a_source_that_can_be_shown(string unread, string shown)
    {
        if (!CanRun) return;

        var verdict = Verdict("wide", sources: "203.0.113.10").Replace("unread\tno", "unread\t" + unread, StringComparison.Ordinal);
        var (code, output) = Setup(Page(verdict: verdict));

        Assert.True(code == 0, output);
        Assert.Contains($"NOTE: port 8471 is open to a wide range {shown}: look at the rule again.", output);
    }

    [Fact]
    public void With_an_unreadable_rule_and_no_source_to_show_it_is_named_once()
    {
        if (!CanRun) return;

        var (code, output) = Setup(Page(verdict: Verdict("wide").Replace("unread\tno", "unread\tyes", StringComparison.Ordinal)));

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: port 8471 is open to a wide range (a rule that could not be read): look at the rule again.", output);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
