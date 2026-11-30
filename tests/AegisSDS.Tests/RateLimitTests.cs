using System.Net;
using System.Text;
using AegisSDS.Core.Malware;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>Replies in order: each request gets the next reply, the last one repeats.</summary>
internal sealed class SequenceHandler : HttpMessageHandler
{
    private readonly Queue<Func<HttpResponseMessage>> _replies;
    private Func<HttpResponseMessage> _last;
    public int Requests { get; private set; }

    public SequenceHandler(params Func<HttpResponseMessage>[] replies)
    {
        _replies = new Queue<Func<HttpResponseMessage>>(replies);
        _last = replies[^1];
    }

    public static HttpResponseMessage Limited(int? retryAfterSeconds = null)
    {
        var r = new HttpResponseMessage((HttpStatusCode)429) { Content = new StringContent("{\"error\":{\"code\":\"QuotaExceededError\"}}") };
        if (retryAfterSeconds is int s) r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(s));
        return r;
    }

    public static HttpResponseMessage Ok(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Requests++;
        var reply = _replies.Count > 0 ? (_last = _replies.Dequeue()) : _last;
        return Task.FromResult(reply());
    }
}

public sealed class RateLimitTests : IDisposable
{
    private readonly string _file = Path.Combine(Path.GetTempPath(), "aegis-rl-" + Guid.NewGuid().ToString("N") + ".txt");
    private readonly List<TimeSpan> _waited = new();

    public RateLimitTests() => File.WriteAllText(_file, "invoice");
    public void Dispose() { try { File.Delete(_file); } catch { } }

    private FileCheckService Service(SequenceHandler handler) =>
        new(new VirusTotalClient(new HttpClient(handler)), () => "key", (t, c) =>
        {
            c.ThrowIfCancellationRequested();
            _waited.Add(t);
            return Task.CompletedTask;
        });

    [Theory]
    [InlineData(null, 60)]
    [InlineData(20, 20)]
    [InlineData(1, 5)]
    [InlineData(900, 120)]
    public void WaitFor_UsesWhatVirusTotalAsked_WithinLimits(int? asked, int expected)
        => Assert.Equal(TimeSpan.FromSeconds(expected), RateLimitPolicy.WaitFor(asked is int s ? TimeSpan.FromSeconds(s) : null));

    [Fact]
    public async Task Limited_ThenOk_WaitsAndTriesAgain_CountingDown()
    {
        var handler = new SequenceHandler(() => SequenceHandler.Limited(10), () => SequenceHandler.Ok(VtJson.Report(0, 0, 60, 10)));
        var reports = new List<FileCheckProgress>();
        var result = await Service(handler).CheckAsync(_file, new SyncProgress(reports.Add));

        Assert.Equal(Verdict.Clean, result.Reputation.Verdict);
        Assert.Equal(2, handler.Requests);
        Assert.Equal(10, _waited.Count);                               // ten one-second ticks
        var waiting = reports.Where(r => r.Stage == FileCheckStage.WaitingForLimit).ToList();
        Assert.Equal(new[] { 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 }, waiting.Select(r => r.SecondsLeft));
        Assert.All(waiting, r => Assert.Equal(1, r.Attempt));
    }

    [Fact]
    public async Task StillLimitedAfterSeveralWaits_GivesUp_SayingItIsProbablyTheDailyLimit()
    {
        var handler = new SequenceHandler(() => SequenceHandler.Limited(5));
        var ex = await Assert.ThrowsAsync<VirusTotalException>(() => Service(handler).CheckAsync(_file));

        Assert.Equal(VirusTotalError.RateLimited, ex.Kind);
        Assert.True(ex.DailyLimitLikely);
        Assert.Equal(RateLimitPolicy.MaxWaits + 1, handler.Requests);
    }

    [Fact]
    public async Task WaitingCanBeCancelled()
    {
        var handler = new SequenceHandler(() => SequenceHandler.Limited(30));
        using var cts = new CancellationTokenSource();
        var service = new FileCheckService(new VirusTotalClient(new HttpClient(handler)), () => "key", (t, c) =>
        {
            cts.Cancel(); // the person clicks Cancel during the countdown
            c.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.CheckAsync(_file, null, cts.Token));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task WithWaitingOff_TheLimitIsReportedStraightAway()
    {
        var handler = new SequenceHandler(() => SequenceHandler.Limited());
        var service = Service(handler);
        service.WaitForLimit = false;
        var ex = await Assert.ThrowsAsync<VirusTotalException>(() => service.CheckAsync(_file));
        Assert.False(ex.DailyLimitLikely);
        Assert.Empty(_waited);
    }

    [Fact]
    public async Task Client_ReadsRetryAfter()
    {
        var client = new VirusTotalClient(new HttpClient(new SequenceHandler(() => SequenceHandler.Limited(42))));
        var ex = await Assert.ThrowsAsync<VirusTotalException>(() => client.LookupAsync(new string('a', 64), "key"));
        Assert.Equal(TimeSpan.FromSeconds(42), ex.RetryAfter);
    }

    private sealed class SyncProgress : IProgress<FileCheckProgress>
    {
        private readonly Action<FileCheckProgress> _a;
        public SyncProgress(Action<FileCheckProgress> a) => _a = a;
        public void Report(FileCheckProgress value) => _a(value);
    }
}
