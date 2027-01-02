using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>The monitoring page speaks Italian and English from one dictionary (<c>const UI = { it: {…}, en: {…} }</c>):
/// every key in both, every <c>data-i18n</c> in both, and the threat-level texts all there.</summary>
public partial class PageI18nTests
{
    /// <summary>The keys the threat levels added: the levels, the chips, the noise toggle and line, the badge, and one
    /// sentence per explanation code the server can send.</summary>
    public static readonly string[] LevelKeys =
    [
        "lvl_dangerous", "lvl_targeted", "lvl_noise", "lvlHint_dangerous", "lvlHint_targeted", "lvlHint_noise",
        "chipAll", "chipShown", "thLevel", "thWhy", "showNoise", "noiseLine", "flagCompromisedWhat", "what_c2", "what_host",
        "ex_scan_ports", "ex_probe_files_not_found", "ex_probe_pages", "ex_login_rejected", "ex_login_bruteforce_rejected",
        "ex_exploit_rejected", "ex_exploit_path_exists", "ex_exploit_succeeded", "ex_blacklisted", "ex_banned", "ex_repeated",
        "ex_login_after_failures", "ex_login_unexpected_country", "ex_host_activity", "ex_c2", "ex_prompt_injection",
        "ex_prompt_injection_delivered", "ex_campaign", "ex_ids", "ex_waf_alerts", "ex_flood", "ex_ics_commands", "ex_login_accepted", "ex_other",
    ];

    private static string Page()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "src", "IntrusionSentinel.Server", "wwwroot", "index.html");
            if (File.Exists(path)) return File.ReadAllText(path);
        }
        throw new FileNotFoundException("wwwroot/index.html not found above the test directory");
    }

    [Fact]
    public void Italian_and_english_have_the_same_keys()
    {
        var (it, en) = Dictionaries(Page());

        Assert.NotEmpty(it);
        None(it.Except(en), "only in Italian");
        None(en.Except(it), "only in English");
    }

    [Fact]
    public void Every_threat_level_text_is_in_both_languages()
    {
        var (it, en) = Dictionaries(Page());

        None(LevelKeys.Where(k => !it.Contains(k)), "missing in Italian");
        None(LevelKeys.Where(k => !en.Contains(k)), "missing in English");
    }

    /// <summary>An address only refused or noticed has zero attempts: the noise among them is behind a button, counted on
    /// it, and whatever its level no row says "0".</summary>
    [Fact]
    public void Rows_with_no_attempts_are_counted_on_a_button_and_never_shown_as_zero()
    {
        var page = Page();
        var (it, en) = Dictionaries(page);

        string[] keys = ["showQuiet", "hideQuiet", "quietHint", "onlyQuiet", "noAttempts"];
        None(keys.Where(k => !it.Contains(k) || !en.Contains(k)), "missing");
        // Only noise may be hidden: a dangerous address can have zero attempts too (a login, activity inside the host).
        Assert.Contains("""const isQuiet = (r) => levelOf(r) === "noise" && !(Number(r.attempts) > 0);""", page, StringComparison.Ordinal);
        Assert.DoesNotContain("""<td class="num">${r.attempts}</td>""", page, StringComparison.Ordinal);
        Assert.DoesNotContain("""<td class="num">${a.attempts}</td>""", page, StringComparison.Ordinal);
    }

    /// <summary>When the places of Azure can no longer be read, what was said is forgotten, so that no zoom or switch draws
    /// it again. A page that was never answered returns before that.</summary>
    [Fact]
    public void Places_of_azure_that_can_no_longer_be_read_are_forgotten()
    {
        var page = Page();
        var start = page.IndexOf("async function refreshAzure", StringComparison.Ordinal);
        Assert.True(start >= 0);
        var failed = page.IndexOf("catch", start, StringComparison.Ordinal);
        var check = page.IndexOf("if (!last.azure) return;", failed, StringComparison.Ordinal);
        var forget = page.IndexOf("last.azure = null;", failed, StringComparison.Ordinal);

        Assert.True(failed >= 0 && check > failed && forget > check, $"catch {failed}, check {check}, forget {forget}");
        // Within the function, not in one that follows it.
        var next = page.IndexOf("\nfunction ", start, StringComparison.Ordinal);
        Assert.True(next < 0 || forget < next);
    }

    /// <summary>The sentence that says the places are no longer updated follows the language: the failure is remembered,
    /// and a change of language writes it again.</summary>
    [Fact]
    public void A_change_of_language_writes_again_that_the_places_of_azure_are_old()
    {
        var page = Page();
        var start = page.IndexOf("async function refreshAzure", StringComparison.Ordinal);
        var failed = page.IndexOf("catch", start, StringComparison.Ordinal);
        var remembered = page.IndexOf("azOld = true;", failed, StringComparison.Ordinal);
        var next = page.IndexOf("\nconst levelCtl", failed, StringComparison.Ordinal);
        Assert.True(start >= 0 && remembered > failed && remembered < next, $"catch {failed}, remembered {remembered}, next {next}");

        var apply = page.IndexOf("function applyLang", StringComparison.Ordinal);
        var end = page.IndexOf("\n}", apply, StringComparison.Ordinal);
        Assert.True(apply >= 0 && end > apply);
        Assert.Contains("if (azOld) $(\"az-note\").textContent = t(\"azStale\");", page[apply..end], StringComparison.Ordinal);
    }

    [Fact]
    public void Every_data_i18n_attribute_has_its_key()
    {
        var page = Page();
        var (it, en) = Dictionaries(page);
        var used = DataI18n().Matches(page).Select(m => m.Groups[1].Value).Distinct().ToList();

        Assert.NotEmpty(used);
        None(used.Where(k => !it.Contains(k) || !en.Contains(k)), "data-i18n without a key");
    }

    [Fact]
    public void Every_explanation_code_the_server_sends_has_a_sentence()
    {
        var (it, _) = Dictionaries(Page());

        foreach (var code in Analysis.ThreatClassifier.Codes)
            Assert.Contains("ex_" + code.Replace('-', '_'), it);
    }

    // The detail of a row of the attempts on Azure (specs/019, contracts/place-detail.md). The page is read as text: the
    // detail's code is the functions that hold the words of "what to do", those that call them and those they call.

    /// <summary>The words of "what to do", as the contract has them in English.</summary>
    private static readonly Dictionary<string, string> WhatToDo = new(StringComparer.Ordinal)
    {
        ["refused-sql-logins"] = "Do you know this address? Refused logins say that it does not pass, not that the password holds. If it is not yours, look in the watch's report whether one of these accounts also got in.",
        ["exploring-requests"] = "Someone is trying functions that ask for credentials. Check who owns those functions and whether any should answer without credentials. A country or a city is everyone there: only an address can be named as yours.",
        ["request-sql-injection"] = "A request carried an SQL injection. Read the application's and the database's logs at these times, and have the function check its input whatever the outcome.",
    };

    [Fact]
    public void Every_key_of_the_detail_of_a_place_is_in_both_languages()
    {
        var page = Page();
        var (it, en) = Dictionaries(page);
        var detail = Detail.Of(page);

        var keys = Regex.Matches(detail.Code, """(?:\bt|\brow)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*[,)\[]""").Select(m => m.Groups[1].Value)
            .Append("azDo").Distinct().ToList();

        None(keys.Where(k => !it.Contains(k)), "missing in Italian");
        None(keys.Where(k => !en.Contains(k)), "missing in English");
    }

    [Fact]
    public void Each_rule_that_makes_a_place_has_words_of_what_to_do_and_no_other_rule_has()
    {
        var page = Page();
        // The rules of CloudPlaces are those whose place the page's answer keeps.
        var now = Cloud.CloudRulesTests.Now;
        var rules = typeof(CloudRules).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string)).Select(f => (string)f.GetRawConstantValue()!)
            .Where(rule => CloudPlaces.ForPage([("Azure", new CloudPlacesFile("Shop", now, [],
                [new CloudPlace(CloudPlaces.Precise, "198.51.100.7", null, null, null, null, rule, "Low", 1, now, now)], 0))], now, 24).Places.Count == 1)
            .Order(StringComparer.Ordinal).ToList();
        Assert.Equal(WhatToDo.Keys.Order(StringComparer.Ordinal), rules);

        var (it, en) = (Words(page, "it"), Words(page, "en"));

        Assert.Equal(rules, it.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(rules, en.Keys.Order(StringComparer.Ordinal));
        Assert.All(rules, rule => Assert.Equal(WhatToDo[rule], en[rule]));
        Assert.All(rules, rule => Assert.True(!string.IsNullOrWhiteSpace(it[rule]) && it[rule] != en[rule], $"no Italian words for {rule}"));
    }

    [Fact]
    public void The_detail_of_a_place_has_every_line_of_the_contract()
    {
        var code = Detail.Of(Page()).Code;

        string[] read = ["azName(", ".severity", "azRule", "azCountOf", ".together", "azTogether", ".watch", "azPrecise",
            "azWideCity", "azWideCountry", "azNoSpot", ".regions", ".regionUnknown", "azNoRegion", "azDo"];
        None(read.Where(r => !code.Contains(r, StringComparison.Ordinal)), "not in the detail");
        // The lines of the two times: the lookup of the place reads them too, so the fields alone would not show that they are there.
        Assert.Matches("""row\(\s*"azFirst"\s*,[^\n]*\.first\b""", code);
        Assert.Matches("""row\(\s*"azLast"\s*,[^\n]*\.last\b""", code);
        // A rule the page does not know gets no advice, not even one the object of the words was born with.
        Assert.True(Regex.IsMatch(code, """Object\.hasOwn\(\s*t\("azDo"\)""") ||
            Regex.Matches(code, """(\w+)\s*=\s*t\("azDo"\)""").Any(m => Regex.IsMatch(code, @"Object\.hasOwn\(\s*" + m.Groups[1].Value + @"\b")),
            "azDo is not looked up with Object.hasOwn");
    }

    /// <summary>A line whose fact is missing is left out: no empty label (FR-024, FR-025, FR-028).</summary>
    [Fact]
    public void A_line_of_the_detail_whose_fact_is_missing_is_left_out()
    {
        var code = Detail.Of(Page()).Code;

        Assert.Matches(@"\.together\s*(\?(?![.?])|&&|\))", code);
        Assert.Matches(@"\.regionUnknown\s*(\?(?![.?])|&&|\))", code);
        // First and last are shown only when they are dates: "Invalid Date" is not a fact.
        Assert.Matches(@"Date\.parse\(|isNaN\(|Number\.isFinite\(", code);
    }

    [Fact]
    public void A_row_of_azure_opens_the_detail_with_a_click_and_with_the_keyboard()
    {
        var page = Page();
        var script = new Script(page);

        var draw = script.Function("drawAzure");
        Assert.Matches(@"<tr\b[^>]*\stabindex=""0""", draw);
        Assert.Matches(@"<tr\b[^>]*\srole=""button""", draw);

        Assert.NotEmpty(script.Listeners("az-rows", "click"));
        var keys = string.Join('\n', script.Listeners("az-rows", "keydown").Select(script.WithCalled));
        Assert.Contains("\"Enter\"", keys, StringComparison.Ordinal);
        Assert.Matches(@""" ""|' '|""Space(bar)?""", keys);
    }

    [Fact]
    public void The_detail_is_a_dialog_that_escape_the_close_button_and_a_click_outside_close()
    {
        var page = Page();
        var script = new Script(page);
        var detail = Detail.Of(page);

        var dialog = Regex.Match(page, """<[^<>]*\srole="dialog"[^<>]*>""");
        Assert.True(dialog.Success, "no element with role=\"dialog\"");
        Assert.Contains("aria-modal=\"true\"", dialog.Value, StringComparison.Ordinal);
        // The dialog, or the element around it.
        var around = Regex.Match(page[..dialog.Index], """<[^<>]*>\s*$""").Value;
        var ids = Regex.Matches(around + dialog.Value, @"\sid=""([\w-]+)""").Select(m => m.Groups[1].Value).ToList();
        Assert.True(ids.Any(id => detail.Code.Contains($"$(\"{id}\")", StringComparison.Ordinal)), "the detail is not drawn in the dialog");

        var escape = script.Statements.Where(s => s.StartsWith("document.addEventListener(\"keydown\"", StringComparison.Ordinal))
            .Select(script.WithCalled).Where(s => s.Contains("\"Escape\"", StringComparison.Ordinal));
        Assert.True(escape.Any(s => ids.Any(id => s.Contains($"$(\"{id}\")", StringComparison.Ordinal))), "Escape does not close the detail");
        var clicks = ids.SelectMany(id => script.Listeners(id, "click")).Select(script.WithCalled).ToList();
        Assert.True(clicks.Any(s => s.Contains("close", StringComparison.OrdinalIgnoreCase) && s.Contains("target", StringComparison.Ordinal)),
            "no click on the close button or outside closes the detail");
        // The focus goes to the close button, and back to the row.
        var focused = Regex.Matches(string.Join('\n', clicks.Append(detail.Code).Concat(escape)).Replace("\r", ""), @"\.focus\(").Count;
        Assert.True(focused >= 2, $"the focus is moved {focused} times");
    }

    [Fact]
    public void The_detail_is_built_only_from_the_last_answer_and_asks_the_server_nothing()
    {
        var page = Page();
        var code = Detail.Of(page).Code;

        Assert.Contains("last.azure", code, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"\bfetch\s*\(|(?<![\w.])api\s*\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|\brefreshAzure\b|\brefresh\s*\(|openInvestigation", code);
        Assert.Single(Regex.Matches(page, "api/azure-places\\?"));
        // Nothing that who tried chose is read, whatever an answer may hold.
        Assert.DoesNotMatch(@"\.(path|paths|fragment|sample|account|accounts|logins|programs|functions|component|components)\b", code);
    }

    /// <summary>At each refresh the place is looked for again by its key: watch, kind, address or country, state and city,
    /// rule, level (and, among places that share it, the first time: see the two tests that follow). Found, it is drawn again,
    /// in the language of the moment; not found, it stays open with the lines it had and says why.</summary>
    [Fact]
    public void A_refresh_and_a_change_of_language_find_the_place_again_by_its_key()
    {
        var page = Page();
        var script = new Script(page);
        var detail = Detail.Of(page);

        string[] key = ["watch", "kind", "address", "country", "state", "city", "rule"];
        var holdsTheKey = detail.Functions.Append(script.Function("drawAzure")).Any(f => Enumerable.Range(0, Math.Max(1, f.Length - 400)).Where(i => i % 50 == 0)
            .Any(i => key.All(k => Regex.IsMatch(f.Substring(i, Math.Min(450, f.Length - i)), @"\." + k + @"\b"))));
        Assert.True(holdsTheKey, "no place of the code compares or joins watch, kind, address, country, state, city and rule");
        Assert.True(detail.Openers.Any(n => Calls(script.Function("drawAzure"), n)), "drawAzure does not draw the open detail again");

        var (it, en) = (LanguageBlock(page, "it"), LanguageBlock(page, "en"));
        Assert.Matches("""non (è )?più[^"`\n]{0,40}periodo""", it);
        Assert.Matches("""no longer[^"`\n]{0,40}period""", en);
    }

    /// <summary>Several places of one answer can share the key (an injection with two levels; one address refused by two database
    /// servers, which the answer does not name). Among them the one with the same first time is taken; if none has it, the only one
    /// left when its first time is earlier, because a first time only moves back; otherwise the place is not found. The redraw and
    /// the close (focus back to the row) look for it in the same way (specs/019, data-model.md).</summary>
    [Fact]
    public void The_redraw_and_the_close_take_the_place_by_its_level_and_first_time_with_one_lookup()
    {
        var script = new Script(Page());
        var redraw = script.Called([script.Function("drawAzure")]);
        var close = script.Called(script.Listeners("az-detail", "click"));

        var lookups = redraw.Intersect(close).Where(n => Regex.IsMatch(script.Functions[n], SameFirst)).ToList();
        Assert.True(lookups.Count > 0, "no function that both the redraw and the close use takes the place with the same first time");

        var lookup = script.Functions[lookups[0]];
        var code = script.WithCalled(lookup);
        string[] key = ["watch", "kind", "address", "country", "state", "city", "rule", "severity"];
        None(key.Where(k => !Regex.IsMatch(code, @"\." + k + @"\s*===\s*[\w$]+\." + k + @"\b")), "not compared by the lookup");
        // The first time breaks a tie and is no part of the key: it can move back while the place stays.
        Assert.DoesNotMatch(@"\.(watch|rule|severity|city)\s*===\s*[\w$.]+\s*&&\s*[\w$]+\.first\s*===|\.first\s*===\s*[\w$.]+\.first\s*&&\s*[\w$]+\.(watch|rule|severity)\b", code);
        // Without the same first time: only when one is left, and its first time is not later than the one that was open.
        Assert.Matches(@"\.length\s*===?\s*1\b", code);
        var parameters = Parameters(lookup);
        string First(string of) => @"(?:(?:Date\.parse|new Date)\(\s*)?(?<![\w$])" + of + @"\.first\b\s*\)?";
        var given = First("(?:" + parameters + ")");
        var candidate = First(@"(?!(?:" + parameters + @")\b)[\w$]+(?:\[0\]|\.at\(0\))?");
        Assert.True(Regex.IsMatch(code, candidate + @"\s*<=?\s*" + given) || Regex.IsMatch(code, given + @"\s*>=?\s*" + candidate),
            "the only place left is not taken just when its first time is earlier than the open one's");
    }

    /// <summary>The lookup takes the place with the same first time.</summary>
    private const string SameFirst = @"\.first\s*===\s*[\w$]+(\[\w+\])?\.first\b";

    /// <summary>The names of a function's parameters, as alternatives of a pattern.</summary>
    private static string Parameters(string function)
    {
        var declared = Regex.Match(function, @"^(?:async )?(?:function \w+\s*\(([^)]*)\)|(?:const|let) \w+ = (?:async )?\(?([^)=]*)\)?\s*=>)");
        var parameters = string.Join('|', (declared.Groups[1].Value + declared.Groups[2].Value)
            .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(Regex.Escape));
        Assert.NotEmpty(parameters);
        return parameters;
    }

    /// <summary>The detail opens on the row that was chosen: the place at the row's index, and what draws it does not then put in
    /// its stead the first place of the answer with the same key. Read from the text: which row is shown is not run.</summary>
    [Fact]
    public void Opening_a_row_does_not_draw_the_first_place_that_shares_its_key()
    {
        var script = new Script(Page());
        var opening = script.Called(script.Listeners("az-rows", "click")).Select(n => script.Functions[n]).ToList();

        Assert.Contains(opening, f => Regex.IsMatch(f, @"\[\s*[\w$]+\.dataset\.i\s*\]"));
        var comparers = script.Functions.Where(f => Regex.IsMatch(f.Value, @"\.watch\s*===")).Select(f => f.Key).ToList();
        var byKeyAlone = new List<string>();
        foreach (var function in opening)
            foreach (Match search in Regex.Matches(function, @"\.(find|findIndex|findLast|findLastIndex)\("))
            {
                var predicate = Block(function, search.Index + search.Length - 1);
                var byKey = Regex.IsMatch(predicate, @"\.watch\s*===") || comparers.Any(n => Regex.IsMatch(predicate, @"(?<![\w$.])" + n + @"\b"));
                if (byKey && !Regex.IsMatch(predicate, @"\.first\b")) byKeyAlone.Add(search.Value + predicate[1..]);
            }
        Assert.True(byKeyAlone.Count == 0, "the first place with the key is taken, whichever row was chosen: " + string.Join(" | ", byKeyAlone));
        // Nor by the key and the first time: two places can share both. The one that was given, when the answer holds it, is itself.
        var lookups = opening.Where(f => Regex.IsMatch(f, SameFirst)).ToList();
        Assert.NotEmpty(lookups);
        Assert.All(lookups, lookup =>
        {
            var given = "(?:" + Parameters(lookup) + ")";
            Assert.Matches(@"\.(includes|indexOf)\(\s*" + given + @"\s*\)|[\w$\])]\s*===\s*" + given + @"(?![\w$.\[])|(?<![\w$.])" + given + @"\s*===\s*[\w$]", lookup);
        });
    }

    /// <summary>"No longer in the period" is said only of a place that is not found and whose watch is there and answered. A watch
    /// whose file is missing is listed under its folder's name, and two watches can share a name: otherwise the note says that the
    /// watch does not answer. A place that is found is not said to be silent.</summary>
    [Fact]
    public void A_place_that_is_not_found_is_out_of_the_period_only_when_a_watch_of_its_name_answered()
    {
        var script = new Script(Page());
        var note = Assert.Single(script.Functions.Values, f => f.Contains("\"azGone\"", StringComparison.Ordinal));
        var lookup = Assert.Single(script.Functions, f => Regex.IsMatch(f.Value, SameFirst)).Key;

        // Neither reason is given before it is known that the place is not found.
        var found = Regex.Match(note, @"(\w+)\s*=\s*(?:[\w$.]+\[\s*)?" + lookup + @"\(");
        Assert.True(found.Success, "the result of the lookup is not kept");
        var stale = note.IndexOf("\"azStale\"", StringComparison.Ordinal);
        Assert.True(stale >= 0, "no azStale");
        var reason = Regex.Match(note[stale..], "\"az(Gone|Silent)\"");
        Assert.True(reason.Success, "no reason after azStale");
        var name = found.Groups[1].Value;
        Assert.Matches(@"!\s*" + name + @"\b(?!\.)|\b" + name + @"\s*(===?\s*(undefined|null|-1\b)|<\s*0\b|\?(?![.?]))", note.Substring(stale, reason.Index));

        // The watch: one of that name that answered, not the absence of a silent one.
        var code = script.WithCalled(note);
        var predicates = Regex.Matches(code, @"\.(some|find|findIndex|filter)\(")
            .Select(m => (Kind: m.Groups[1].Value, Text: Block(code, m.Index + m.Length - 1))).ToList();
        Assert.True(predicates.Any(x => Regex.IsMatch(x.Text, @"\.name\s*===\s*[\w$.]+\.watch\b|\.watch\s*===\s*[\w$]+\.name\b")), "no watch is looked for by the place's name");
        Assert.True(predicates.Any(x => Regex.IsMatch(x.Text, @"(?<![!\w$.])[\w$]+\.answered\b(?!\s*(===?\s*false|!==?\s*true))")),
            "no watch that answered is looked for: a watch that is missing would pass for one that answered");
        Assert.DoesNotMatch(@"!\s*[\w$]+\.answered\b|\.answered\s*(===?\s*false|!==?\s*true)|\.every\(", note);
    }

    /// <summary>The rows are drawn again every 30 seconds: the row that had the focus has it again, found by the key of its place
    /// (the order of the rows can change), and a redraw takes the focus from nowhere else.</summary>
    [Fact]
    public void A_redraw_of_the_rows_gives_the_focus_back_to_the_row_of_the_same_place()
    {
        var script = new Script(Page());
        const string Replaced = @"\$\(""az-rows""\)\.(innerHTML\s*=(?!\s*"""")|replaceChildren\()";
        var draws = script.Called([script.Function("drawAzure")]).Select(n => script.Functions[n]).Prepend(script.Function("drawAzure"));
        var draw = draws.FirstOrDefault(f => Regex.IsMatch(f, Replaced));
        Assert.True(draw is not null, "the rows are not written by drawAzure or what it calls");
        var at = Regex.Match(draw, Replaced).Index;
        // The redraw of the open detail is another matter: its lookup is not the rows'.
        string Part(string text) => script.WithCalled(Regex.Replace(text, @"(?<![\w$])drawAzPlace\(\);", ""));
        var (before, after) = (Part(draw[..at]), Part(draw[at..]));

        Assert.True(before.Contains("activeElement", StringComparison.Ordinal) && before.Contains("az-rows", StringComparison.Ordinal),
            "the row that has the focus is not read before the rows are replaced");
        Assert.True(Regex.IsMatch(after, @"\.focus\("), "no row is given the focus after the rows are replaced");
        var lookup = Assert.Single(script.Functions, f => Regex.IsMatch(f.Value, SameFirst)).Key;
        Assert.True(Calls(before, lookup) || Calls(after, lookup), "the row is not found by the key of its place");
        // The old row's number says nothing of the new answer's places: before the rows are replaced, they are not indexed.
        Assert.DoesNotMatch(@"(?<![\w$.])places\s*\[|\bview\.places(\s*\|\|\s*\[\]\))?\s*\[", draw[..at]);
    }

    /// <summary>The detail says <c>aria-modal</c>: Tab does not leave it while it is open, and does as always when it is not.</summary>
    [Fact]
    public void Tab_does_not_leave_the_open_detail()
    {
        var script = new Script(Page());
        string[] onDetail = ["$(\"az-detail\").addEventListener(\"keydown\"", "$(\"az-detail-close\").addEventListener(\"keydown\""];
        var handlers = script.Statements.Where(s => onDetail.Any(x => s.StartsWith(x, StringComparison.Ordinal))).Select(script.WithCalled)
            // On the whole document only when it asks whether the detail is open.
            .Concat(script.Statements.Where(s => s.StartsWith("document.addEventListener(\"keydown\"", StringComparison.Ordinal))
                .Select(s => script.WithCalled(Regex.Replace(s, @"(?<![\w$])closeAzPlace\(\);", "")))
                .Where(s => Regex.IsMatch(s, @"\bazShown\b|\$\(""az-detail""\)\.classList\.contains\(""on""\)")))
            .ToList();

        const string Refused = @"===\s*""Tab""[\s\S]*?\.preventDefault\(|!==\s*""Tab""[^\n;]*\)\s*return\b[\s\S]*?\.preventDefault\(";
        Assert.True(handlers.Any(h => Regex.IsMatch(h, Refused)), "no key handler of the open detail keeps Tab in it");
    }

    /// <summary>A click on the detail's text leaves the focus on the page's body: the Tab that is cancelled brings it to the
    /// close button, or the button cannot be reached with the keyboard.</summary>
    [Fact]
    public void The_Tab_that_is_cancelled_gives_the_focus_to_the_close_button_of_the_detail()
    {
        var script = new Script(Page());
        var handler = Assert.Single(script.Statements, s => s.StartsWith("document.addEventListener(\"keydown\"", StringComparison.Ordinal)
            && s.Contains("\"Tab\"", StringComparison.Ordinal) && s.Contains("azShown", StringComparison.Ordinal));

        // In the same branch as preventDefault: in its block, after a guard that returns, or in the same expression. Never a
        // statement after an "if" with no braces, which would move the focus at every key.
        const string Focus = @"\$\(""az-detail-close""\)\.focus\(\)";
        const string Cancel = @"\w+\.preventDefault\(\)";
        Assert.Matches($@"(\{{|\breturn\s*;)\s*({Cancel}\s*[;,]\s*{Focus}|{Focus}\s*[;,]\s*{Cancel})|{Cancel}\s*,\s*{Focus}", handler);
        // A sign-in that comes up over the detail keeps its Tab.
        Assert.Contains("signin-on", handler, StringComparison.Ordinal);
        Assert.Contains("$(\"login\")", handler, StringComparison.Ordinal);
    }

    /// <summary>When the places can no longer be read, or a watch stops answering, an open detail does not pass for today's.</summary>
    [Fact]
    public void An_open_detail_says_when_it_is_not_current()
    {
        var page = Page();
        var script = new Script(page);
        var detail = Detail.Of(page);

        Assert.Contains("azStale", detail.Code, StringComparison.Ordinal);
        Assert.Contains("azSilent", detail.Code, StringComparison.Ordinal);
        var refresh = script.Function("refreshAzure");
        var failed = refresh[refresh.IndexOf("catch", StringComparison.Ordinal)..];
        Assert.True(detail.Openers.Any(n => Calls(failed, n)), "a failed refresh leaves the open detail as it was");
    }

    /// <summary>AC-015, the page's half: what a file of a watch holds is text, and a field the page does not name is never shown.</summary>
    [Fact]
    public void The_detail_of_a_place_escapes_every_field_and_shows_no_unknown_verdict()
    {
        var detail = Detail.Of(Page());

        Assert.Contains("esc(", detail.Code, StringComparison.Ordinal);
        const string Field = @"\.(address|city|state|country|watch|rule|severity|count|first|last|region)\b";
        var bare = new List<string>();
        foreach (var function in detail.Functions)
        {
            var left = WithoutCalls(function, "esc");
            // Inside a template: a field, or what only formats one, without esc(). A condition is not shown.
            foreach (Match open in Regex.Matches(left, @"\$\{"))
            {
                var inside = Block(left, open.Index + 1);
                if (Regex.IsMatch(inside, Field + @"(?!\s*(\?(?![.?])|&&|===|==|!==|!=|\)))|\b(azName|azHow|azWhen|sev)\("))
                    bare.Add("$" + inside);
            }
            bare.AddRange(Regex.Matches(left, """(<[^"'`\n]*["'`]\s*\+\s*(\w+""" + Field + @"|azName\(|azWhen\(|sev\())").Select(m => m.Value));
        }
        // A row helper that puts an argument into the page as it is: whoever calls it escapes that argument.
        foreach (var helper in detail.Functions)
        {
            var declared = Regex.Match(helper, @"^(?:async )?(?:function (\w+)\s*\(([^)]*)\)|(?:const|let) (\w+) = (?:async )?\(?([^)=]*)\)?\s*=>)");
            var parameters = (declared.Groups[2].Value + declared.Groups[4].Value).Split(',', StringSplitOptions.TrimEntries);
            if (!parameters.Any(x => x.Length > 0 && helper.Contains("${" + x + "}", StringComparison.Ordinal) && helper.Contains('<'))) continue;
            var name = declared.Groups[1].Value + declared.Groups[3].Value;
            foreach (var left in detail.Functions.Where(f => f != helper).Select(f => WithoutCalls(f, "esc")))
                foreach (Match call in Regex.Matches(left, @"(?<![\w$.])" + name + @"\("))
                {
                    var arguments = Block(left, call.Index + call.Length - 1);
                    // Only what is passed as it is: what another call makes of a field is that call's answer.
                    var direct = arguments[1..^1];
                    while (Regex.IsMatch(direct, @"(?<=\w)\([^()]*\)")) direct = Regex.Replace(direct, @"(?<=\w)\([^()]*\)", "_");
                    if (Regex.IsMatch(direct, Field + @"(?=\s*([,|]|$))") || Regex.IsMatch(arguments, @"\b(azName|azHow|azWhen|sev)\(")) bare.Add(name + arguments);
                }
        }
        Assert.True(bare.Count == 0, "not escaped: " + string.Join(" | ", bare));
        // No line is made by walking what the answer holds: a verdict, or any field, that the page does not name shows nothing.
        Assert.DoesNotMatch(@"Object\.(keys|values|entries|getOwnPropertyNames)\(|JSON\.stringify\(|for\s*\(\s*(const|let|var)\s+\w+\s+in\b", detail.Code);
    }

    private static string LanguageBlock(string page, string language)
    {
        var body = Block(page, page.IndexOf('{', page.IndexOf("const UI = {", StringComparison.Ordinal)));
        return Block(body, IndexOfKey(body, language));
    }

    /// <summary>The entries of <c>azDo</c> of one language, as the page shows them.</summary>
    private static Dictionary<string, string> Words(string page, string language)
    {
        var dictionary = LanguageBlock(page, language);
        var start = Regex.Match(dictionary, @"\bazDo\s*:\s*\{");
        Assert.True(start.Success, $"no azDo in {language}");
        return Regex.Matches(Block(dictionary, start.Index + start.Length - 1), """"["']([\w-]+)["']\s*:\s*(["'`])((?:\\.|(?!\2)[^\\])*)\2"""")
            .ToDictionary(m => m.Groups[1].Value, m => Regex.Replace(m.Groups[3].Value, @"\\(.)", "$1"), StringComparer.Ordinal);
    }

    private static bool Calls(string code, string name) => Regex.IsMatch(code, @"(?<![\w$.\-""'/])" + Regex.Escape(name) + @"(?=\s*[(),;])");

    /// <summary>The code without the calls of <paramref name="name"/>, arguments included.</summary>
    private static string WithoutCalls(string code, string name)
    {
        while (Regex.Match(code, @"(?<![\w$.])" + name + @"\(") is { Success: true } call)
        {
            var end = call.Index + call.Length - 1;
            foreach (var (i, _, depth) in Scan(code, end))
            {
                end = i;
                if (depth == 0) break;
            }
            code = code[..call.Index] + "_" + code[(end + 1)..];
        }
        return code;
    }

    /// <summary>The page's script as its top-level statements: each starts at the first column.</summary>
    private sealed class Script
    {
        /// <summary>Not followed: they draw or ask far more than one detail.</summary>
        public static readonly string[] Apart = ["t", "esc", "drawAzure", "refreshAzure", "applyLang", "refresh", "setView", "start"];

        public List<string> Statements { get; }
        public Dictionary<string, string> Functions { get; } = new(StringComparer.Ordinal);

        public Script(string page)
        {
            var from = page.LastIndexOf("<script>", StringComparison.Ordinal);
            var code = page[from..page.LastIndexOf("</script>", StringComparison.Ordinal)].Replace("\r", "");
            code = Regex.Replace(code, @"/\*[\s\S]*?\*/|(?<=^|\s)//.*$", "", RegexOptions.Multiline);
            Statements = Regex.Split(code, @"\n(?=[^\s})\]])").ToList();
            foreach (var s in Statements)
            {
                var m = Regex.Match(s, @"^(?:async )?function (\w+)|^(?:const|let) (\w+) = (?:async )?(?:\([^\n]*?\)|\w+) =>");
                if (m.Success) Functions.TryAdd(m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value, s);
            }
        }

        public string Function(string name)
        {
            Assert.True(Functions.TryGetValue(name, out var body), $"no function {name}");
            return body!;
        }

        public List<string> Listeners(string id, string kind) =>
            Statements.Where(s => s.StartsWith($"$(\"{id}\").addEventListener(\"{kind}\"", StringComparison.Ordinal)).ToList();

        public HashSet<string> Called(IEnumerable<string> code)
        {
            var found = new HashSet<string>(StringComparer.Ordinal);
            var next = new Queue<string>(code);
            while (next.TryDequeue(out var s))
                foreach (var (name, body) in Functions)
                    if (!Apart.Contains(name) && Calls(s, name) && found.Add(name))
                        next.Enqueue(body);
            return found;
        }

        public string WithCalled(string statement) => string.Join('\n', Called([statement]).Select(n => Functions[n]).Prepend(statement));
    }

    /// <summary>The code of the detail: its functions, and the listeners that call them or are on the rows. <c>Openers</c>: the
    /// functions that draw or open it, which a formatter such as <c>azName</c> is not.</summary>
    private sealed record Detail(List<string> Openers, List<string> Functions, string Code)
    {
        public static Detail Of(string page)
        {
            var script = new Script(page);
            var names = script.Functions.Where(f => !Script.Apart.Contains(f.Key) && Regex.IsMatch(f.Value, @"\bazDo\b")).Select(f => f.Key).ToHashSet(StringComparer.Ordinal);
            Assert.True(names.Count > 0, "no detail: no function of the page, apart from those that draw the list, reads azDo");
            // Those that call them.
            for (var grown = true; grown;)
            {
                grown = false;
                foreach (var (name, body) in script.Functions)
                    if (!Script.Apart.Contains(name) && !names.Contains(name) && names.Any(n => Calls(body, n)))
                        grown = names.Add(name);
            }
            var listeners = script.Statements.Where(s => !script.Functions.ContainsValue(s) && s.Contains("addEventListener", StringComparison.Ordinal)
                && (s.StartsWith("$(\"az-rows\")", StringComparison.Ordinal) || names.Any(n => Calls(s, n)))).ToList();
            var openers = names.ToList();
            names.UnionWith(script.Called(names.Select(n => script.Functions[n]).Concat(listeners)));
            var functions = names.Select(n => script.Functions[n]).ToList();
            return new Detail(openers, functions, string.Join('\n', functions.Concat(listeners)));
        }
    }

    private static void None(IEnumerable<string> keys, string what)
    {
        var list = keys.Order(StringComparer.Ordinal).ToList();
        Assert.True(list.Count == 0, $"{what}: {string.Join(", ", list)}");
    }

    /// <summary>The top-level keys of <c>UI.it</c> and <c>UI.en</c>: a small scanner that skips strings, template
    /// literals (with their <c>${…}</c>) and nested objects.</summary>
    private static (HashSet<string> It, HashSet<string> En) Dictionaries(string page)
    {
        var start = page.IndexOf("const UI = {", StringComparison.Ordinal);
        Assert.True(start >= 0, "const UI not found");
        var body = Block(page, page.IndexOf('{', start));
        var it = TopKeys(Block(body, IndexOfKey(body, "it")));
        var en = TopKeys(Block(body, IndexOfKey(body, "en")));
        return (it, en);
    }

    private static int IndexOfKey(string obj, string key)
    {
        var m = new Regex(@"[{,]\s*" + key + @"\s*:\s*\{").Match(obj);
        Assert.True(m.Success, $"{key} not found");
        return m.Index + m.Length - 1;
    }

    /// <summary>The text of the object that opens at <paramref name="open"/>, braces included.</summary>
    private static string Block(string s, int open)
    {
        var depth = 0;
        foreach (var (i, _, d) in Scan(s, open))
        {
            depth = d;
            if (depth == 0) return s[open..(i + 1)];
        }
        throw new InvalidOperationException("unbalanced");
    }

    private static HashSet<string> TopKeys(string obj)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var code = new StringBuilder();
        // Only the characters at depth 1, outside strings: the keys are there.
        foreach (var (i, c, depth) in Scan(obj, 0))
            code.Append(depth == 1 && c != '\0' ? obj[i] : ' ');
        foreach (Match m in TopKey().Matches(code.ToString())) keys.Add(m.Groups[1].Value);
        return keys;
    }

    /// <summary>Walks the code from <paramref name="from"/>: each position with its character (<c>\0</c> inside a string)
    /// and the nesting depth (braces, brackets, parentheses) after it.</summary>
    private static IEnumerable<(int Index, char Char, int Depth)> Scan(string s, int from)
    {
        var depth = 0;
        var templates = new Stack<int>();   // brace depth at which each open ${ of a template literal started
        char? quote = null;
        for (var i = from; i < s.Length; i++)
        {
            var c = s[i];
            if (quote is not null)
            {
                if (c == '\\') { yield return (i, '\0', depth); i++; continue; }
                if (quote == '`' && c == '$' && i + 1 < s.Length && s[i + 1] == '{')
                {
                    quote = null; depth++; templates.Push(depth); i++;
                    yield return (i, '\0', depth);
                    continue;
                }
                if (c == quote) quote = null;
                yield return (i, '\0', depth);
                continue;
            }
            if (c is '"' or '\'' or '`') { quote = c; yield return (i, '\0', depth); continue; }
            if (c == '/' && i + 1 < s.Length && s[i + 1] == '/') { while (i < s.Length && s[i] != '\n') i++; continue; }
            if (c is '{' or '(' or '[') depth++;
            else if (c is ')' or ']') depth--;
            else if (c == '}')
            {
                if (templates.Count > 0 && templates.Peek() == depth) { templates.Pop(); depth--; quote = '`'; yield return (i, '\0', depth); continue; }
                depth--;
            }
            yield return (i, c, depth);
            if (depth == 0 && i > from) yield break;
        }
    }

    [GeneratedRegex(@"data-i18n(?:-placeholder)?=""([^""]+)""")]
    private static partial Regex DataI18n();

    [GeneratedRegex(@"(?:^|[{,])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:")]
    private static partial Regex TopKey();
}
