using System.Net;
using System.Text.Json;
using AegisSDS.Core.Malware;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>Detailed-view parsing, plain-words advice, the engine list filters and the exports.</summary>
public class ScanReportTests
{
    private const string Sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static string FullReply(int engines = 6) => JsonSerializer.Serialize(new
    {
        data = new
        {
            attributes = new Dictionary<string, object?>
            {
                ["last_analysis_stats"] = new Dictionary<string, int>
                {
                    ["malicious"] = 3, ["suspicious"] = 1, ["harmless"] = 1, ["undetected"] = 1,
                    ["type-unsupported"] = 2, ["timeout"] = 1, ["confirmed-timeout"] = 0, ["failure"] = 1,
                },
                ["last_analysis_results"] = Enumerable.Range(0, engines).ToDictionary(i => $"Engine{i:000}", i => (object?)new Dictionary<string, object?>
                {
                    ["engine_name"] = i == 0 ? "<script>alert(1)</script>" : $"Engine{i:000}",
                    ["category"] = (i % 8) switch
                    {
                        0 or 1 or 2 => "malicious", 3 => "suspicious", 4 => "harmless", 5 => "undetected", 6 => "type-unsupported", _ => "timeout",
                    },
                    ["result"] = i < 4 ? $"Trojan.Gen.{i}" : null,
                    ["engine_version"] = $"{i}.0.1",
                    ["engine_update"] = "20261128",
                }),
                ["popular_threat_classification"] = new Dictionary<string, object?>
                {
                    ["suggested_threat_label"] = "trojan.agent/gen",
                    ["popular_threat_category"] = new[] { new { value = "downloader", count = 2 }, new { value = "trojan", count = 9 } },
                    ["popular_threat_name"] = new[] { new { value = "agent", count = 5 } },
                },
                ["tags"] = new[] { "peexe", "overlay" },
                ["signature_info"] = new Dictionary<string, string> { ["product"] = "Totally Legit", ["verified"] = "Unsigned" },
                ["total_votes"] = new Dictionary<string, int> { ["harmless"] = 1, ["malicious"] = 7 },
                ["type_description"] = "Win32 EXE",
            },
        },
    });

    private static async Task<FileReputation> Parse(string json)
    {
        var client = new VirusTotalClient(new HttpClient(StubHandler.Replies(HttpStatusCode.OK, json)));
        return await client.LookupAsync(Sha, "key");
    }

    // ---------- Parsing ----------

    [Fact]
    public async Task Parses_DetailedFields()
    {
        var r = await Parse(FullReply());

        Assert.Equal(4, r.NotChecked);
        Assert.Equal(new[] { "peexe", "overlay" }, r.Tags);
        Assert.Equal("trojan", r.ThreatCategories[0].Value); // most common first
        Assert.Equal(9, r.ThreatCategories[0].Count);
        Assert.Equal("agent", Assert.Single(r.ThreatNames).Value);
        Assert.Equal("Totally Legit", r.Signature!.Product);
        Assert.Equal("Unsigned", r.Signature.Verified);
        Assert.Equal(7, r.VotesMalicious);
        Assert.Equal(1, r.VotesHarmless);
        Assert.NotNull(r.RawJson);

        var engine = r.Vendors!.First(v => v.Engine == "Engine001");
        Assert.Equal("1.0.1", engine.EngineVersion);
        Assert.Equal(new DateOnly(2026, 11, 28), engine.EngineUpdated);
    }

    [Fact]
    public async Task MissingOptionalFields_GiveEmptyValues()
    {
        var r = await Parse(VtJson.Report(0, 0, 50, 10));
        Assert.Empty(r.Tags);
        Assert.Empty(r.ThreatCategories);
        Assert.Null(r.Signature);
        Assert.Null(r.VotesHarmless);
        Assert.Equal(0, r.NotChecked);
    }

    [Fact]
    public async Task WrongTypes_InOptionalFields_AreIgnored()
    {
        string json = """
            { "data": { "attributes": {
              "last_analysis_stats": { "malicious": 0, "harmless": 3 },
              "tags": "not-an-array",
              "popular_threat_classification": { "popular_threat_category": [ { "value": 5 }, "x", { "value": "trojan", "count": "many" } ] },
              "signature_info": [],
              "total_votes": { "harmless": "lots" },
              "last_analysis_results": { "A": { "category": "malicious", "engine_update": "not a date" } }
            } } }
            """;
        var r = await Parse(json);
        Assert.Empty(r.Tags);
        Assert.Equal(0, Assert.Single(r.ThreatCategories).Count);
        Assert.Null(r.Signature);
        Assert.Null(r.VotesHarmless);
        Assert.Null(r.Vendors![0].EngineUpdated);
    }

    [Fact]
    public async Task HugeEngineList_IsHandled()
    {
        var r = await Parse(FullReply(engines: 500));
        Assert.Equal(500, r.Vendors!.Count);
        Assert.Equal(500, VendorList.Count(r.Vendors, VendorFilter.All));
    }

    // ---------- Advice ----------

    [Theory]
    [InlineData(Verdict.Clean)]
    [InlineData(Verdict.Suspicious)]
    [InlineData(Verdict.Malicious)]
    [InlineData(Verdict.NotKnown)]
    public void EveryVerdict_HasMeaningAndSteps(Verdict v)
    {
        var r = new FileReputation(v, 0, 0, 0, 0, null, null, Sha);
        Assert.False(string.IsNullOrWhiteSpace(ScanAdvice.Headline(v)));
        Assert.False(string.IsNullOrWhiteSpace(ScanAdvice.Meaning(r)));
        Assert.NotEmpty(ScanAdvice.WhatToDo(v));
    }

    [Fact]
    public void NotKnown_NeverSaysSafe()
    {
        var r = FileReputation.Unknown(Sha);
        Assert.DoesNotContain("safe", ScanAdvice.Headline(r.Verdict), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("does NOT mean it is safe", ScanAdvice.Meaning(r));
        Assert.DoesNotContain(ScanAdvice.WhatToDo(r.Verdict), s => s.Contains("you can use", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Malicious_SaysDoNotOpen_AndDelete()
    {
        var steps = ScanAdvice.WhatToDo(Verdict.Malicious);
        Assert.Contains(steps, s => s.StartsWith("Do not open"));
        Assert.Contains(steps, s => s.StartsWith("Delete"));
        Assert.Contains(steps, s => s.Contains("Windows Security"));
    }

    [Theory]
    [InlineData("trojan", "Trojan: a program that pretends to be useful")]
    [InlineData("Ransomware", "Ransomware:")]
    [InlineData("pua", "Potentially unwanted program")]
    [InlineData("somethingnew", "Somethingnew: a kind of harmful program.")]
    public void ThreatCategories_InEverydayWords(string category, string expectedStart)
        => Assert.StartsWith(expectedStart, ScanAdvice.ExplainCategory(category));

    [Fact]
    public async Task MainThreat_UsesMostCommonCategory()
        => Assert.StartsWith("Trojan:", ScanAdvice.MainThreat(await Parse(FullReply())));

    [Fact]
    public async Task CountLine_UsesFlaggedOfChecked()
        => Assert.Equal("4 of 6 security engines flagged this file.", ScanAdvice.CountLine(await Parse(FullReply())));

    // ---------- Engine list ----------

    [Fact]
    public async Task Filters_Search_Sort()
    {
        var vendors = (await Parse(FullReply(engines: 8))).Vendors!;
        Assert.Equal(8, VendorList.Count(vendors, VendorFilter.All));
        Assert.Equal(4, VendorList.Count(vendors, VendorFilter.Flagged));
        Assert.Equal(1, VendorList.Count(vendors, VendorFilter.Suspicious));
        Assert.Equal(2, VendorList.Count(vendors, VendorFilter.Clean));
        Assert.Equal(2, VendorList.Count(vendors, VendorFilter.DidNotCheck));

        Assert.Single(VendorList.Apply(vendors, VendorFilter.All, "gen.2", VendorSort.WorstFirst));
        Assert.Single(VendorList.Apply(vendors, VendorFilter.All, "engine005", VendorSort.WorstFirst));

        var worst = VendorList.Apply(vendors, VendorFilter.All, null, VendorSort.WorstFirst);
        Assert.Equal(VendorCategory.Malicious, worst[0].Category);
        var byName = VendorList.Apply(vendors, VendorFilter.All, null, VendorSort.EngineName);
        Assert.Equal(byName.Select(v => v.Engine).OrderBy(n => n, StringComparer.OrdinalIgnoreCase), byName.Select(v => v.Engine));
    }

    // ---------- Exports ----------

    private static async Task<FileCheckResult> Result() =>
        new("invoice <b>.exe", 12_345, Sha, await Parse(FullReply()));

    [Fact]
    public async Task Text_HasVerdictStepsEnginesAndAttribution()
    {
        string text = ScanReport.ToText(await Result(), new DateTime(2026, 11, 29, 10, 0, 0));
        Assert.Contains("This file is very likely harmful", text);
        Assert.Contains("4 of 6 security engines flagged", text);
        Assert.Contains("What to do:", text);
        Assert.Contains(Sha, text);
        Assert.Contains("Trojan.Gen.1", text);
        Assert.Contains("Results provided by VirusTotal", text);
        Assert.Contains("never left this PC", text);
    }

    [Fact]
    public async Task Html_EscapesEverythingFromOutside()
    {
        string html = ScanReport.ToHtml(await Result(), DateTime.Now);
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.DoesNotContain("<b>.exe", html);
        Assert.Contains("Content-Security-Policy", html);
        Assert.Contains("Results provided by VirusTotal", html);
    }

    [Fact]
    public async Task Json_IsVirusTotalsReply_AndValid()
    {
        string json = ScanReport.ToJson(await Result());
        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.TryGetProperty("data", out _));
        Assert.DoesNotContain("x-apikey", json);
    }

    [Fact]
    public void Json_ForUnknownFile_SaysNotKnown()
    {
        string json = ScanReport.ToJson(new FileCheckResult("a.exe", 1, Sha, FileReputation.Unknown(Sha)));
        Assert.Contains("\"knownToVirusTotal\": false", json);
    }

    [Fact]
    public async Task Facts_LeaveOutEmptyValues()
    {
        var facts = ScanReport.Facts(await Parse(FullReply()));
        Assert.Contains(facts, f => f.Label == "Community votes" && f.Value == "1 harmless, 7 harmful");
        Assert.DoesNotContain(facts, f => string.IsNullOrWhiteSpace(f.Value));
        Assert.Empty(ScanReport.Facts(FileReputation.Unknown(Sha)));
    }
}
