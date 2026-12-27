// privacy-scan: allow-file domain.internal reason="Synthetic RFC 8375 home.arpa names are classifier fixtures only; no network lookup or deployed domain"

using System.Net;

namespace TsubasaSharp.V1.Dns.Tests;

public sealed class PoolRoutingTests
{
    [Fact]
    public async Task Pool_ReplacesTransactionId_ValidatesQuestion_AndRestoresClientTransaction()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.10", 120);
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("primary", upstream, options: new DnsPoolOptions { TimeProvider = clock });

        DnsMessage first = TestDns.Query("example.test", id: 0x1111);
        DnsMessage firstResponse = await pool.ResolveAsync(first);

        Assert.Equal(1, upstream.Calls);
        DnsMessage observed = Assert.Single(upstream.ObservedQueries);
        Assert.NotEqual(first.Id, observed.Id);
        Assert.True(firstResponse.IsResponse);
        Assert.Equal(first.Id, firstResponse.Id);
        Assert.Equal(DnsRcode.NoError, firstResponse.Rcode);
        Assert.True(Assert.Single(firstResponse.Questions).Matches(first.Questions[0]));
        Assert.Equal(IPAddress.Parse("203.0.113.10"), AnswerAddress(firstResponse));
        Assert.Equal(120u, Assert.Single(firstResponse.Answers).Ttl);

        DnsMessage second = TestDns.Query("EXAMPLE.TEST", id: 0x2222);
        DnsMessage secondResponse = await pool.ResolveAsync(second);

        Assert.Equal(1, upstream.Calls);
        Assert.Equal(0x2222, secondResponse.Id);
        Assert.True(Assert.Single(secondResponse.Questions).Matches(second.Questions[0]));
        Assert.Equal(IPAddress.Parse("203.0.113.10"), AnswerAddress(secondResponse));
        Assert.Equal(1, pool.Cache.Hits);
        Assert.Equal(1, pool.Cache.Misses);
        DnsPoolHealthSnapshot health = pool.GetHealth();
        Assert.Equal(1, health.UpstreamQueries);
        Assert.Equal(1, health.Succeeded);
        Assert.Equal(1, health.CacheHits);
        Assert.Equal(DnsPoolState.Healthy, health.State);
    }

    [Fact]
    public async Task Pool_RejectsInvalidUpstreamResponsesWithoutServingOrCachingThem()
    {
        string[] cases = ["wrong-id", "wrong-question", "truncated"];
        foreach (string failureCase in cases)
        {
            var upstream = new FakeUpstream((query, _) =>
            {
                DnsMessage response = TestDns.AnswerA(query, "203.0.113.99");
                if (failureCase == "wrong-id")
                {
                    response.Id = unchecked((ushort)(query.Id ^ 1));
                }
                else if (failureCase == "wrong-question")
                {
                    response.Questions[0] = response.Questions[0].WithName(DnsName.Parse("other.test"));
                }
                else
                {
                    response.Truncated = true;
                }

                return ValueTask.FromResult(response);
            });
            var pool = new DnsPool("p", upstream, options: new DnsPoolOptions { FailureThreshold = 100 });
            DnsMessage queryForCase = TestDns.Query("victim.test", id: 0x3131);

            DnsMessage result = await pool.ResolveAsync(queryForCase);

            Assert.Equal(DnsRcode.ServerFailure, result.Rcode);
            Assert.Equal(queryForCase.Id, result.Id);
            Assert.True(Assert.Single(result.Questions).Matches(queryForCase.Questions[0]));
            Assert.Equal(1, upstream.Calls);
            Assert.Equal(0, pool.Cache.Count);
            Assert.Equal(1, pool.GetHealth().Failed);
        }
    }

    [Fact]
    public async Task Pool_UpstreamFailureAndTimeout_ReturnServerFailureWithoutRetryOrCaching()
    {
        FakeUpstream failing = FakeUpstream.Fail();
        var failingPool = new DnsPool("failing", failing, options: new DnsPoolOptions { FailureThreshold = 100 });
        DnsMessage first = TestDns.Query("failure.test", id: 0x4111);
        DnsMessage firstResult = await failingPool.ResolveAsync(first);
        Assert.Equal(DnsRcode.ServerFailure, firstResult.Rcode);
        Assert.Equal(first.Id, firstResult.Id);
        Assert.True(Assert.Single(firstResult.Questions).Matches(first.Questions[0]));
        DnsMessage secondResult = await failingPool.ResolveAsync(TestDns.Query("failure.test", id: 0x4222));
        Assert.Equal(DnsRcode.ServerFailure, secondResult.Rcode);
        Assert.Equal(2, failing.Calls);
        Assert.Equal(0, failingPool.Cache.Count);
        DnsPoolHealthSnapshot failedHealth = failingPool.GetHealth();
        Assert.Equal(2, failedHealth.Failed);
        Assert.Equal(0, failedHealth.Succeeded);
        Assert.Equal(DnsUpstreamFailure.Connection, failedHealth.LastFailureKind);
        Assert.NotEqual(DnsPoolState.Healthy, failedHealth.State);

        var stalled = new FakeUpstream(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return null!;
        });
        var timeoutPool = new DnsPool("timeout", stalled, options: new DnsPoolOptions
        {
            Timeout = TimeSpan.FromMilliseconds(80),
            FailureThreshold = 100,
        });
        DnsMessage timeoutQuery = TestDns.Query("timeout.test", id: 0x4333);
        DnsMessage timeoutResult = await timeoutPool.ResolveAsync(timeoutQuery);
        Assert.Equal(DnsRcode.ServerFailure, timeoutResult.Rcode);
        Assert.Equal(timeoutQuery.Id, timeoutResult.Id);
        Assert.Equal(1, stalled.Calls);
        Assert.Equal(0, timeoutPool.Cache.Count);
        DnsPoolHealthSnapshot timeoutHealth = timeoutPool.GetHealth();
        Assert.Equal(1, timeoutHealth.Timeouts);
        Assert.Equal(1, timeoutHealth.Failed);
        Assert.Equal(DnsUpstreamFailure.Timeout, timeoutHealth.LastFailureKind);
    }

    [Fact]
    public async Task Cache_PositiveTtlAgesAndExpiresWithManualClock()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.20", 10);
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions { TimeProvider = clock });

        DnsMessage first = await pool.ResolveAsync(TestDns.Query("ttl.test", id: 0x5101));
        Assert.Equal(10u, Assert.Single(first.Answers).Ttl);
        clock.Advance(TimeSpan.FromSeconds(3));
        DnsMessage second = await pool.ResolveAsync(TestDns.Query("ttl.test", id: 0x5102));
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(0x5102, second.Id);
        Assert.Equal(7u, Assert.Single(second.Answers).Ttl);
        clock.Advance(TimeSpan.FromSeconds(7));
        DnsMessage third = await pool.ResolveAsync(TestDns.Query("ttl.test", id: 0x5103));
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(0x5103, third.Id);
        Assert.Equal(10u, Assert.Single(third.Answers).Ttl);
        Assert.Equal(1, pool.Cache.Expirations);
        Assert.Equal(1, pool.Cache.Hits);
    }

    [Fact]
    public async Task Cache_NegativeNameErrorRequiresSoaAndAges()
    {
        var upstream = new FakeUpstream((query, _) =>
        {
            DnsMessage response = TestDns.Reply(query, DnsRcode.NameError);
            response.Authority.Add(Soa("test", 30, 8));
            return ValueTask.FromResult(response);
        });
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions { TimeProvider = clock });

        DnsMessage first = await pool.ResolveAsync(TestDns.Query("missing.test", id: 0x5201));
        Assert.Equal(DnsRcode.NameError, first.Rcode);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(1, pool.Cache.Count);
        clock.Advance(TimeSpan.FromSeconds(3));
        DnsMessage second = await pool.ResolveAsync(TestDns.Query("missing.test", id: 0x5202));
        Assert.Equal(DnsRcode.NameError, second.Rcode);
        Assert.Equal(0x5202, second.Id);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(27u, Assert.Single(second.Authority).Ttl);
        clock.Advance(TimeSpan.FromSeconds(6));
        DnsMessage third = await pool.ResolveAsync(TestDns.Query("missing.test", id: 0x5203));
        Assert.Equal(DnsRcode.NameError, third.Rcode);
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(1, pool.Cache.Expirations);

        var noSoa = new FakeUpstream((query, _) =>
            ValueTask.FromResult(TestDns.Reply(query, DnsRcode.NameError)));
        var noSoaPool = new DnsPool("nosoa", noSoa, options: new DnsPoolOptions { TimeProvider = clock });
        DnsMessage withoutSoa = await noSoaPool.ResolveAsync(TestDns.Query("nosoa.test", id: 0x5210));
        Assert.Equal(DnsRcode.NameError, withoutSoa.Rcode);
        Assert.Equal(0, noSoaPool.Cache.Count);
        await noSoaPool.ResolveAsync(TestDns.Query("nosoa.test", id: 0x5211));
        Assert.Equal(2, noSoa.Calls);
    }

    [Fact]
    public async Task Cache_NegativeNoDataCappedBySoaAndOptionExpires()
    {
        var upstream = new FakeUpstream((query, _) =>
        {
            DnsMessage response = TestDns.Reply(query, DnsRcode.NoError);
            response.Authority.Add(Soa("test", 30, 20));
            return ValueTask.FromResult(response);
        });
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions
        {
            TimeProvider = clock,
            CacheOptions = new DnsResponseCacheOptions { MaxNegativeTtlSeconds = 5 },
        });

        DnsMessage first = await pool.ResolveAsync(TestDns.Query("nodata.test", id: 0x5301));
        Assert.Equal(DnsRcode.NoError, first.Rcode);
        Assert.Empty(first.Answers);
        Assert.Equal(1, pool.Cache.Count);
        clock.Advance(TimeSpan.FromSeconds(4));
        DnsMessage second = await pool.ResolveAsync(TestDns.Query("nodata.test", id: 0x5302));
        Assert.Equal(DnsRcode.NoError, second.Rcode);
        Assert.Empty(second.Answers);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(26u, Assert.Single(second.Authority).Ttl);
        clock.Advance(TimeSpan.FromSeconds(2));
        await pool.ResolveAsync(TestDns.Query("nodata.test", id: 0x5303));
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(1, pool.Cache.Expirations);
    }

    [Fact]
    public async Task Cache_FilterDropsPoisonedAnswersAndAdditionalRecords()
    {
        var upstream = new FakeUpstream((query, _) =>
        {
            if (query.Questions[0].Name.ToCanonicalString() == "victim.test")
            {
                DnsMessage response = TestDns.Reply(query);
                response.Answers.Add(DnsRecord.CreateA(DnsName.Parse("victim.test"), IPAddress.Parse("203.0.113.1"), 60));
                response.Answers.Add(DnsRecord.CreateA(DnsName.Parse("bank.test"), IPAddress.Parse("203.0.113.99"), 600));
                response.Additional.Add(DnsRecord.CreateA(DnsName.Parse("bank.test"), IPAddress.Parse("203.0.113.98"), 600));
                return ValueTask.FromResult(response);
            }

            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.2"));
        });
        var pool = new DnsPool("p", upstream);
        DnsMessage victim = await pool.ResolveAsync(TestDns.Query("victim.test"));
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(victim));
        Assert.Empty(victim.Additional);
        Assert.Equal(1, pool.Cache.Count);

        DnsMessage bank = await pool.ResolveAsync(TestDns.Query("bank.test"));
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(bank));
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(2, pool.Cache.Count);
    }

    [Fact]
    public async Task Cache_CnameChainIsFilteredCachedAndAged()
    {
        var upstream = new FakeUpstream((query, _) =>
        {
            DnsMessage response = TestDns.Reply(query);
            response.Answers.Add(DnsRecord.CreateCname(DnsName.Parse("alias.test"), DnsName.Parse("target.test"), 100));
            response.Answers.Add(DnsRecord.CreateCname(DnsName.Parse("target.test"), DnsName.Parse("final.test"), 60));
            response.Answers.Add(DnsRecord.CreateA(DnsName.Parse("final.test"), IPAddress.Parse("203.0.113.5"), 30));
            response.Answers.Add(DnsRecord.CreateA(DnsName.Parse("poison.test"), IPAddress.Parse("203.0.113.99"), 600));
            return ValueTask.FromResult(response);
        });
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions { TimeProvider = clock });

        DnsMessage first = await pool.ResolveAsync(TestDns.Query("alias.test", id: 0x5401));
        Assert.Equal(3, first.Answers.Count);
        Assert.Equal(DnsRecordType.CNAME, first.Answers[0].Type);
        Assert.Equal(DnsRecordType.CNAME, first.Answers[1].Type);
        Assert.Equal(DnsRecordType.A, first.Answers[2].Type);
        Assert.Equal(IPAddress.Parse("203.0.113.5"), AnswerAddressFromRecord(first.Answers[2]));
        clock.Advance(TimeSpan.FromSeconds(10));
        DnsMessage second = await pool.ResolveAsync(TestDns.Query("alias.test", id: 0x5402));
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(0x5402, second.Id);
        Assert.Equal(3, second.Answers.Count);
        Assert.Equal(90u, second.Answers[0].Ttl);
        Assert.Equal(50u, second.Answers[1].Ttl);
        Assert.Equal(20u, second.Answers[2].Ttl);
        Assert.Equal(IPAddress.Parse("203.0.113.5"), AnswerAddressFromRecord(second.Answers[2]));
        clock.Advance(TimeSpan.FromSeconds(21));
        DnsMessage third = await pool.ResolveAsync(TestDns.Query("alias.test", id: 0x5403));
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(100u, third.Answers[0].Ttl);
        Assert.Equal(1, pool.Cache.Expirations);
    }

    [Fact]
    public async Task Cache_KeySeparatesEdnsFlagsAndBypassesEdnsOptions()
    {
        var upstream = new FakeUpstream((query, _) =>
            ValueTask.FromResult(TestDns.AnswerA(query, query.Edns is { DnssecOk: true } ? "203.0.113.66" : "203.0.113.60")));
        var pool = new DnsPool("p", upstream);

        DnsMessage plain = await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5501));
        Assert.Equal(IPAddress.Parse("203.0.113.60"), AnswerAddress(plain));
        Assert.Equal(1, upstream.Calls);

        DnsMessage ednsPlain = await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5502,
            edns: new DnsEdns(udpPayloadSize: 1232, dnssecOk: false)));
        Assert.Equal(IPAddress.Parse("203.0.113.60"), AnswerAddress(ednsPlain));
        Assert.Equal(2, upstream.Calls);

        var ednsDo = new DnsEdns(udpPayloadSize: 1232, dnssecOk: true);
        DnsMessage doFirst = await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5503, edns: ednsDo));
        Assert.Equal(IPAddress.Parse("203.0.113.66"), AnswerAddress(doFirst));
        Assert.Equal(3, upstream.Calls);
        DnsMessage doSecond = await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5504, edns: ednsDo));
        Assert.Equal(IPAddress.Parse("203.0.113.66"), AnswerAddress(doSecond));
        Assert.Equal(0x5504, doSecond.Id);
        Assert.Equal(3, upstream.Calls);

        DnsMessage largerPayload = await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5505,
            edns: new DnsEdns(udpPayloadSize: 4096, dnssecOk: true)));
        Assert.Equal(IPAddress.Parse("203.0.113.66"), AnswerAddress(largerPayload));
        Assert.Equal(4, upstream.Calls);

        var withOption = new DnsEdns(udpPayloadSize: 1232, dnssecOk: true,
            options: [new DnsEdnsOption(10, new byte[] { 1, 2, 3 })]);
        await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5506, edns: withOption));
        await pool.ResolveAsync(TestDns.Query("edns.test", id: 0x5507, edns: withOption));
        Assert.Equal(6, upstream.Calls);
        Assert.Equal(4, pool.Cache.Count);
        Assert.Equal(1, pool.Cache.Hits);
    }

    [Fact]
    public async Task Cache_KeySeparatesCheckingDisabledAndRestoresClientFlag()
    {
        var upstream = new FakeUpstream((query, _) =>
            ValueTask.FromResult(TestDns.AnswerA(query, query.CheckingDisabled ? "203.0.113.71" : "203.0.113.70")));
        var pool = new DnsPool("p", upstream);

        DnsMessage cdQuery = TestDns.Query("cd.test", id: 0x5510);
        cdQuery.CheckingDisabled = true;
        DnsMessage cdReply = await pool.ResolveAsync(cdQuery);
        Assert.Equal(IPAddress.Parse("203.0.113.71"), AnswerAddress(cdReply));
        Assert.True(cdReply.CheckingDisabled);
        Assert.Equal(1, upstream.Calls);

        DnsMessage plainReply = await pool.ResolveAsync(TestDns.Query("cd.test", id: 0x5511));
        Assert.Equal(IPAddress.Parse("203.0.113.70"), AnswerAddress(plainReply));
        Assert.False(plainReply.CheckingDisabled);
        Assert.Equal(2, upstream.Calls);

        DnsMessage cdAgain = await pool.ResolveAsync(cdQuery);
        Assert.Equal(IPAddress.Parse("203.0.113.71"), AnswerAddress(cdAgain));
        Assert.Equal(0x5510, cdAgain.Id);
        Assert.True(cdAgain.CheckingDisabled);
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(1, pool.Cache.Hits);
    }

    [Fact]
    public async Task Pool_CircuitBreakerOpensAtThresholdAndRecoversAfterHalfOpenProbe()
    {
        var clock = new ManualTimeProvider();
        int failing = 1;
        var upstream = new FakeUpstream((query, _) =>
        {
            if (Volatile.Read(ref failing) == 1)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.Connection, "Synthetic failure.");
            }

            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.77"));
        });
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions
        {
            TimeProvider = clock,
            FailureThreshold = 2,
            CircuitBreakDuration = TimeSpan.FromSeconds(30),
        });

        DnsMessage first = await pool.ResolveAsync(TestDns.Query("one.test", id: 0x5601));
        Assert.Equal(DnsRcode.ServerFailure, first.Rcode);
        DnsPoolHealthSnapshot degraded = pool.GetHealth();
        Assert.Equal(DnsPoolState.Degraded, degraded.State);
        Assert.Equal(1, degraded.ConsecutiveFailures);
        Assert.Null(degraded.CircuitOpenUntil);

        DnsMessage second = await pool.ResolveAsync(TestDns.Query("two.test", id: 0x5602));
        Assert.Equal(DnsRcode.ServerFailure, second.Rcode);
        DnsPoolHealthSnapshot opened = pool.GetHealth();
        Assert.Equal(DnsPoolState.Unavailable, opened.State);
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), opened.CircuitOpenUntil);

        DnsMessage third = await pool.ResolveAsync(TestDns.Query("three.test", id: 0x5603));
        Assert.Equal(DnsRcode.ServerFailure, third.Rcode);
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(1, pool.GetHealth().RejectedCircuitOpen);

        clock.Advance(TimeSpan.FromSeconds(31));
        Volatile.Write(ref failing, 0);
        DnsMessage fourth = await pool.ResolveAsync(TestDns.Query("four.test", id: 0x5604));
        Assert.Equal(IPAddress.Parse("203.0.113.77"), AnswerAddress(fourth));
        Assert.Equal(3, upstream.Calls);
        DnsPoolHealthSnapshot recovered = pool.GetHealth();
        Assert.Equal(DnsPoolState.Healthy, recovered.State);
        Assert.Null(recovered.CircuitOpenUntil);
        Assert.Equal(0, recovered.ConsecutiveFailures);
        Assert.Equal(1, recovered.Succeeded);

        DnsMessage fifth = await pool.ResolveAsync(TestDns.Query("five.test", id: 0x5605));
        Assert.Equal(IPAddress.Parse("203.0.113.77"), AnswerAddress(fifth));
        Assert.Equal(4, upstream.Calls);
        Assert.Equal(5, pool.GetHealth().TotalRequests);
        Assert.Equal(4, pool.GetHealth().UpstreamQueries);
    }

    [Fact]
    public async Task Pool_HalfOpenCircuitAllowsOnlyOneProbe()
    {
        var clock = new ManualTimeProvider();
        int phase = 0;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var upstream = new FakeUpstream(async (query, cancellationToken) =>
        {
            if (Volatile.Read(ref phase) == 0)
            {
                throw new DnsUpstreamException(DnsUpstreamFailure.Connection, "Synthetic failure.");
            }

            await gate.Task.WaitAsync(cancellationToken);
            return TestDns.AnswerA(query, "203.0.113.88");
        });
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions
        {
            TimeProvider = clock,
            FailureThreshold = 1,
            CircuitBreakDuration = TimeSpan.FromSeconds(10),
        });

        DnsMessage failed = await pool.ResolveAsync(TestDns.Query("open.test", id: 0x5701));
        Assert.Equal(DnsRcode.ServerFailure, failed.Rcode);
        clock.Advance(TimeSpan.FromSeconds(11));
        Volatile.Write(ref phase, 1);

        Task<DnsMessage> probeTask = pool.ResolveAsync(TestDns.Query("probe.test", id: 0x5702)).AsTask();
        Assert.Equal(1, pool.GetHealth().ActiveQueries);
        Assert.False(probeTask.IsCompleted);
        Assert.Equal(2, upstream.Calls);

        DnsMessage rejected = await pool.ResolveAsync(TestDns.Query("second.test", id: 0x5703));
        Assert.Equal(DnsRcode.ServerFailure, rejected.Rcode);
        Assert.Equal(2, upstream.Calls);
        Assert.Equal(1, pool.GetHealth().RejectedCircuitOpen);

        gate.SetResult();
        DnsMessage probed = await probeTask;
        Assert.Equal(IPAddress.Parse("203.0.113.88"), AnswerAddress(probed));
        Assert.Equal(0x5702, probed.Id);
        DnsPoolHealthSnapshot healthy = pool.GetHealth();
        Assert.Equal(0, healthy.ActiveQueries);
        Assert.Equal(DnsPoolState.Healthy, healthy.State);
        Assert.Equal(1, healthy.Succeeded);
    }

    [Fact]
    public async Task Pool_ConcurrencyBudgetRejectsExcessWithExplicitServerFailure()
    {
        var gate = new TaskCompletionSource<DnsMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var upstream = new FakeUpstream((_, _) => new ValueTask<DnsMessage>(gate.Task));
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions { MaxConcurrentQueries = 1 });
        DnsMessage firstQuery = TestDns.Query("busy.test", id: 0x5801);
        ValueTask<DnsMessage> pending = pool.ResolveAsync(firstQuery);
        Assert.False(pending.IsCompleted);
        Assert.Single(upstream.ObservedQueries);
        Assert.Equal(1, pool.GetHealth().ActiveQueries);

        DnsMessage rejected = await pool.ResolveAsync(TestDns.Query("rejected.test", id: 0x5802));
        Assert.Equal(DnsRcode.ServerFailure, rejected.Rcode);
        Assert.Equal(0x5802, rejected.Id);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(1, pool.GetHealth().RejectedOverloaded);

        DnsMessage observed = Assert.Single(upstream.ObservedQueries);
        gate.SetResult(TestDns.AnswerA(observed, "203.0.113.12"));
        DnsMessage first = await pending;
        Assert.Equal(IPAddress.Parse("203.0.113.12"), AnswerAddress(first));
        Assert.Equal(0x5801, first.Id);
        Assert.Equal(1, upstream.Calls);
        DnsMessage cached = await pool.ResolveAsync(TestDns.Query("busy.test", id: 0x5803));
        Assert.Equal(0x5803, cached.Id);
        Assert.Equal(IPAddress.Parse("203.0.113.12"), AnswerAddress(cached));
        DnsPoolHealthSnapshot health = pool.GetHealth();
        Assert.Equal(0, health.ActiveQueries);
        Assert.Equal(1, health.CacheHits);
        Assert.Equal(1, health.RejectedOverloaded);
    }

    [Fact]
    public async Task Cache_EntryBudget_EjectsLeastRecentlyUsedEntry()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.30", 60);
        var clock = new ManualTimeProvider();
        var pool = new DnsPool("p", upstream, options: new DnsPoolOptions
        {
            TimeProvider = clock,
            CacheOptions = new DnsResponseCacheOptions { MaxEntries = 2 },
        });

        await pool.ResolveAsync(TestDns.Query("one.test"));
        await pool.ResolveAsync(TestDns.Query("two.test"));
        await pool.ResolveAsync(TestDns.Query("one.test"));
        await pool.ResolveAsync(TestDns.Query("three.test"));
        Assert.Equal(2, pool.Cache.Count);
        await pool.ResolveAsync(TestDns.Query("one.test"));
        await pool.ResolveAsync(TestDns.Query("two.test"));
        await pool.ResolveAsync(TestDns.Query("one.test"));

        Assert.Equal(4, upstream.Calls);
        Assert.Equal(2, pool.Cache.Evictions);
        Assert.Equal(3, pool.Cache.Hits);
        Assert.Equal(2, pool.Cache.Count);
    }

    [Fact]
    public void Cache_ByteBudget_RejectsOversizedAndEvictsToStayWithinLimit()
    {
        var clock = new ManualTimeProvider();
        var cache = new DnsResponseCache(new DnsResponseCacheOptions { MaxBytes = 220 }, clock);
        DnsMessage firstQuery = TestDns.Query("a.test", id: 1);
        cache.Store(firstQuery, TestDns.AnswerA(firstQuery, "203.0.113.1", 60));
        Assert.Equal(1, cache.Count);
        Assert.InRange(cache.ApproximateBytes, 1L, 220L);

        DnsMessage secondQuery = TestDns.Query("bb.test", id: 2);
        cache.Store(secondQuery, TestDns.AnswerA(secondQuery, "203.0.113.2", 60));
        Assert.Equal(1, cache.Count);
        Assert.True(cache.ApproximateBytes <= 220);
        Assert.True(cache.Evictions >= 1);
        Assert.False(cache.TryGet(firstQuery, out _));
        Assert.True(cache.TryGet(secondQuery, out _));

        DnsMessage hugeQuery = TestDns.Query("huge.test", id: 3);
        DnsMessage hugeResponse = TestDns.Reply(hugeQuery);
        for (int i = 0; i < 50; i++)
        {
            hugeResponse.Answers.Add(DnsRecord.CreateA(DnsName.Parse("huge.test"), IPAddress.Loopback, 60));
        }

        cache.Store(hugeQuery, hugeResponse);
        Assert.Equal(1, cache.Count);
        Assert.True(cache.ApproximateBytes <= 220);
        Assert.True(cache.TryGet(secondQuery, out _));
    }

    [Fact]
    public async Task Router_SplitDnsRoutesToExactlyOnePoolAndKeepsPerPoolCachesSeparate()
    {
        FakeUpstream upstreamA = FakeUpstream.AnswerA("203.0.113.1");
        FakeUpstream upstreamB = FakeUpstream.AnswerA("203.0.113.2");
        var poolA = new DnsPool("a", upstreamA);
        var poolB = new DnsPool("b", upstreamB);
        var router = new DnsRouter([poolA, poolB], new DnsRouterOptions("a"), new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "corp.test", "b")]));

        DnsMessage? corp = await router.ResolveAsync(TestDns.Query("www.corp.test", id: 0x6101));
        Assert.NotNull(corp);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(corp));
        Assert.Equal(0, upstreamA.Calls);
        Assert.Equal(1, upstreamB.Calls);

        DnsMessage? other = await router.ResolveAsync(TestDns.Query("www.other.test", id: 0x6102));
        Assert.NotNull(other);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(other));
        Assert.Equal(1, upstreamA.Calls);
        Assert.Equal(1, upstreamB.Calls);

        router.UpdateRouting(new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "corp.test", "a")]));
        DnsMessage? moved = await router.ResolveAsync(TestDns.Query("www.corp.test", id: 0x6103));
        Assert.NotNull(moved);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(moved));
        Assert.Equal(0x6103, moved.Id);
        Assert.Equal(2, upstreamA.Calls);
        Assert.Equal(1, upstreamB.Calls);

        router.UpdateRouting(new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "corp.test", "b")]));
        DnsMessage? cachedInB = await router.ResolveAsync(TestDns.Query("www.corp.test", id: 0x6104));
        Assert.NotNull(cachedInB);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(cachedInB));
        Assert.Equal(0x6104, cachedInB.Id);
        Assert.Equal(1, upstreamB.Calls);
        Assert.Equal(1, poolB.Cache.Hits);
        Assert.Equal(0, poolA.Cache.Hits);

        router.UpdateRouting(new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "corp.test", "a")]));
        DnsMessage? cachedInA = await router.ResolveAsync(TestDns.Query("www.corp.test", id: 0x6105));
        Assert.NotNull(cachedInA);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(cachedInA));
        Assert.Equal(2, upstreamA.Calls);
        Assert.Equal(1, poolA.Cache.Hits);
    }

    [Fact]
    public async Task Router_FailureReturnsServerFailure_DoesNotQueryOtherPoolsOrCache()
    {
        FakeUpstream primaryUpstream = FakeUpstream.Fail();
        FakeUpstream backupUpstream = FakeUpstream.AnswerA("203.0.113.9");
        var primary = new DnsPool("primary", primaryUpstream, options: new DnsPoolOptions { FailureThreshold = 100 });
        var backup = new DnsPool("backup", backupUpstream);
        var router = new DnsRouter([primary, backup], new DnsRouterOptions("primary"),
            new DnsRoutingConfiguration(routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "special.test", "backup")]));

        DnsMessage query = TestDns.Query("www.example.test", id: 0x6201);
        DnsMessage? result = await router.ResolveAsync(query);
        Assert.NotNull(result);
        Assert.Equal(DnsRcode.ServerFailure, result.Rcode);
        Assert.Equal(query.Id, result.Id);
        Assert.True(Assert.Single(result.Questions).Matches(query.Questions[0]));
        Assert.Equal(1, primaryUpstream.Calls);
        Assert.Equal(0, backupUpstream.Calls);
        Assert.Equal(0, backup.Cache.Count);
        Assert.Equal(0, primary.Cache.Count);
        Assert.Equal(1, primary.GetHealth().Failed);

        DnsMessage? routed = await router.ResolveAsync(TestDns.Query("api.special.test", id: 0x6202));
        Assert.NotNull(routed);
        Assert.Equal(IPAddress.Parse("203.0.113.9"), AnswerAddress(routed));
        Assert.Equal(1, primaryUpstream.Calls);
        Assert.Equal(1, backupUpstream.Calls);
    }

    [Fact]
    public async Task Router_BlockRulesPrecedeRoutesAndReturnConfiguredRcode()
    {
        FakeUpstream remoteUpstream = FakeUpstream.AnswerA("203.0.113.1");
        FakeUpstream fallbackUpstream = FakeUpstream.AnswerA("203.0.113.2");
        var remote = new DnsPool("remote", remoteUpstream);
        var fallback = new DnsPool("fallback", fallbackUpstream);
        var blocks = new DnsBlockRule[]
        {
            new(DnsDomainMatchKind.Keyword, "priority", DnsRcode.Refused),
            new(DnsDomainMatchKind.ExactDomain, "priority.example", DnsRcode.NameError),
            new(DnsDomainMatchKind.Keyword, "ads", DnsRcode.Refused),
            new(DnsDomainMatchKind.ExactDomain, "exact.example", DnsRcode.NameError),
            new(DnsDomainMatchKind.Regex, "tracker[0-9]+\\.example", DnsRcode.Refused),
        };
        var router = new DnsRouter([remote, fallback], new DnsRouterOptions("fallback"), new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "example", "remote")], blocks: blocks));

        DnsMessage? priority = await router.ResolveAsync(TestDns.Query("priority.example"));
        Assert.NotNull(priority);
        Assert.Equal(DnsRcode.Refused, priority.Rcode);
        DnsMessage? ads = await router.ResolveAsync(TestDns.Query("sub.ads.example"));
        Assert.NotNull(ads);
        Assert.Equal(DnsRcode.Refused, ads.Rcode);
        DnsMessage? exact = await router.ResolveAsync(TestDns.Query("exact.example"));
        Assert.NotNull(exact);
        Assert.Equal(DnsRcode.NameError, exact.Rcode);
        DnsMessage? tracker = await router.ResolveAsync(TestDns.Query("tracker42.example"));
        Assert.NotNull(tracker);
        Assert.Equal(DnsRcode.Refused, tracker.Rcode);
        Assert.Equal(0, remoteUpstream.Calls);
        Assert.Equal(0, fallbackUpstream.Calls);

        DnsMessage? allowed = await router.ResolveAsync(TestDns.Query("api.example", id: 0x6301));
        Assert.NotNull(allowed);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(allowed));
        Assert.Equal(1, remoteUpstream.Calls);
        Assert.Equal(0, fallbackUpstream.Calls);
        DnsMessage? notBlocked = await router.ResolveAsync(TestDns.Query("tracker42.example.evil", id: 0x6302));
        Assert.NotNull(notBlocked);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(notBlocked));
        Assert.Equal(1, remoteUpstream.Calls);
        Assert.Equal(1, fallbackUpstream.Calls);
    }

    [Fact]
    public async Task Router_SupportsAllMatchKindsWithFirstMatchWins()
    {
        FakeUpstream upstreamA = FakeUpstream.AnswerA("203.0.113.1");
        FakeUpstream upstreamB = FakeUpstream.AnswerA("203.0.113.2");
        FakeUpstream upstreamC = FakeUpstream.AnswerA("203.0.113.3");
        var poolA = new DnsPool("a", upstreamA);
        var poolB = new DnsPool("b", upstreamB);
        var poolC = new DnsPool("c", upstreamC);
        var routes = new DnsPoolRouteRule[]
        {
            new(DnsDomainMatchKind.ExactDomain, "exact.route.test", "c"),
            new(DnsDomainMatchKind.Regex, "special\\.route\\.test", "c"),
            new(DnsDomainMatchKind.Regex, "rx[0-9]+\\.match\\.test", "c"),
            new(DnsDomainMatchKind.Keyword, "keywordonly", "c"),
            new(DnsDomainMatchKind.DomainSuffix, "route.test", "b"),
        };
        var router = new DnsRouter([poolA, poolB, poolC], new DnsRouterOptions("a"), new DnsRoutingConfiguration(routes: routes));
        (string Name, string Expected)[] cases =
        [
            ("exact.route.test", "203.0.113.3"),
            ("sub.exact.route.test", "203.0.113.2"),
            ("special.route.test", "203.0.113.3"),
            ("sub.special.route.test", "203.0.113.2"),
            ("rx12.match.test", "203.0.113.3"),
            ("rx12.match.test.evil", "203.0.113.1"),
            ("my-KEYWORDONLY-host.test", "203.0.113.3"),
            ("api.route.test", "203.0.113.2"),
            ("route.test", "203.0.113.2"),
            ("notroute.test", "203.0.113.1"),
            ("other.test", "203.0.113.1"),
        ];
        ushort id = 0x6401;
        foreach ((string name, string expected) in cases)
        {
            DnsMessage? result = await router.ResolveAsync(TestDns.Query(name, id: id++));
            Assert.NotNull(result);
            Assert.Equal(IPAddress.Parse(expected), AnswerAddress(result));
        }
    }

    [Fact]
    public async Task Router_InvalidUpdateKeepsLastGoodRoute()
    {
        FakeUpstream upstreamA = FakeUpstream.AnswerA("203.0.113.1");
        FakeUpstream upstreamB = FakeUpstream.AnswerA("203.0.113.2");
        var poolA = new DnsPool("a", upstreamA);
        var poolB = new DnsPool("b", upstreamB);
        DnsRoutingConfiguration initial = new(routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "keep.test", "b")]);
        var router = new DnsRouter([poolA, poolB], new DnsRouterOptions("a"), initial);

        DnsMessage? first = await router.ResolveAsync(TestDns.Query("api.keep.test", id: 0x6501));
        Assert.NotNull(first);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(first));
        Assert.Equal(1, upstreamB.Calls);

        Assert.Throws<ArgumentException>(() => router.UpdateRouting(new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "keep.test", "missing")])));
        Assert.Throws<ArgumentException>(() => router.UpdateRouting(new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.Regex, "(", "a")])));
        Assert.Same(initial, router.Configuration);

        DnsMessage? second = await router.ResolveAsync(TestDns.Query("api.keep.test", id: 0x6502));
        Assert.NotNull(second);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(second));
        Assert.Equal(0x6502, second.Id);
        Assert.Equal(1, upstreamB.Calls);
        DnsMessage? other = await router.ResolveAsync(TestDns.Query("other.test", id: 0x6503));
        Assert.NotNull(other);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(other));
        Assert.Equal(1, upstreamA.Calls);
    }

    [Fact]
    public async Task Router_RejectsMalformedOrUnsupportedQueriesWithoutUpstreamIo()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.1");
        var pool = new DnsPool("p", upstream);
        var router = new DnsRouter([pool], new DnsRouterOptions("p"));

        DnsMessage? rdFalse = await router.ResolveAsync(TestDns.Query("example.test", recursionDesired: false));
        Assert.NotNull(rdFalse);
        Assert.Equal(DnsRcode.Refused, rdFalse.Rcode);
        DnsMessage? any = await router.ResolveAsync(TestDns.Query("example.test", DnsRecordType.ANY));
        Assert.NotNull(any);
        Assert.Equal(DnsRcode.Refused, any.Rcode);

        DnsMessage badOpcode = TestDns.Query("example.test");
        badOpcode.Opcode = 2;
        DnsMessage? badOpcodeResult = await router.ResolveAsync(badOpcode);
        Assert.NotNull(badOpcodeResult);
        Assert.Equal(DnsRcode.NotImplemented, badOpcodeResult.Rcode);

        DnsMessage noQuestion = TestDns.Query("example.test");
        noQuestion.Questions.Clear();
        DnsMessage? noQuestionResult = await router.ResolveAsync(noQuestion);
        Assert.NotNull(noQuestionResult);
        Assert.Equal(DnsRcode.FormatError, noQuestionResult.Rcode);

        DnsMessage? badEdns = await router.ResolveAsync(TestDns.Query("example.test", edns: new DnsEdns(version: 1)));
        Assert.NotNull(badEdns);
        Assert.Equal(DnsRcode.BadVersion, badEdns.Rcode);

        DnsMessage responseShaped = TestDns.Query("example.test");
        responseShaped.IsResponse = true;
        Assert.Null(await router.ResolveAsync(responseShaped));
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(0, pool.Cache.Count);
    }

    [Fact]
    public async Task Router_Ipv6DisabledReturnsAaaaNoDataAndStillResolvesA()
    {
        var upstream = new FakeUpstream((query, _) =>
            ValueTask.FromResult(query.Questions[0].Type == DnsRecordType.AAAA
                ? AnswerAaaa(query, "2001:db8::8")
                : TestDns.AnswerA(query, "203.0.113.8")));
        var pool = new DnsPool("p", upstream);
        var disabled = new DnsRouter([pool], new DnsRouterOptions("p") { Ipv6Enabled = false });

        DnsMessage query = TestDns.Query("family.test", DnsRecordType.AAAA, id: 0x6601);
        DnsMessage? noData = await disabled.ResolveAsync(query);
        Assert.NotNull(noData);
        Assert.Equal(DnsRcode.NoError, noData.Rcode);
        Assert.Empty(noData.Answers);
        Assert.Equal(query.Id, noData.Id);
        Assert.True(Assert.Single(noData.Questions).Matches(query.Questions[0]));
        Assert.Equal(0, upstream.Calls);

        DnsMessage? v4 = await disabled.ResolveAsync(TestDns.Query("family.test", id: 0x6602));
        Assert.NotNull(v4);
        Assert.Equal(IPAddress.Parse("203.0.113.8"), AnswerAddress(v4));
        Assert.Equal(1, upstream.Calls);

        var enabled = new DnsRouter([pool], new DnsRouterOptions("p"));
        DnsMessage? v6 = await enabled.ResolveAsync(TestDns.Query("family.test", DnsRecordType.AAAA, id: 0x6603));
        Assert.NotNull(v6);
        Assert.Single(v6.Answers);
        Assert.Equal(IPAddress.Parse("2001:db8::8"), AnswerAddress(v6));
        Assert.Equal(2, upstream.Calls);
    }

    [Fact]
    public async Task Router_BlockRulesWinOverIpv6DisabledNoData()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.9");
        var pool = new DnsPool("p", upstream);
        var configuration = new DnsRoutingConfiguration(
            blocks: [new DnsBlockRule(DnsDomainMatchKind.DomainSuffix, "blocked.test", DnsRcode.NameError)]);
        var router = new DnsRouter([pool], new DnsRouterOptions("p") { Ipv6Enabled = false }, configuration);

        DnsMessage? blockedV6 = await router.ResolveAsync(TestDns.Query("www.blocked.test", DnsRecordType.AAAA, id: 0x6611));
        Assert.NotNull(blockedV6);
        Assert.Equal(DnsRcode.NameError, blockedV6.Rcode);
        Assert.Equal(0x6611, blockedV6.Id);
        Assert.Equal(0, upstream.Calls);

        DnsMessage? allowedV6 = await router.ResolveAsync(TestDns.Query("allowed.test", DnsRecordType.AAAA, id: 0x6612));
        Assert.NotNull(allowedV6);
        Assert.Equal(DnsRcode.NoError, allowedV6.Rcode);
        Assert.Empty(allowedV6.Answers);
        Assert.Equal(0, upstream.Calls);
    }

    [Fact]
    public async Task Router_PrivateDomainsRequireExplicitLocalPool()
    {
        FakeUpstream remoteUpstream = FakeUpstream.AnswerA("203.0.113.1");
        FakeUpstream localUpstream = FakeUpstream.AnswerA("203.0.113.2");
        var remote = new DnsPool("remote", remoteUpstream);
        var local = new DnsPool("local", localUpstream, isLocal: true);
        var router = new DnsRouter([remote, local], new DnsRouterOptions("remote"));

        DnsMessage? lan = await router.ResolveAsync(TestDns.Query("printer.home.arpa", id: 0x6701));
        Assert.NotNull(lan);
        Assert.Equal(DnsRcode.Refused, lan.Rcode);
        DnsMessage? singleLabel = await router.ResolveAsync(TestDns.Query("nas", id: 0x6702));
        Assert.NotNull(singleLabel);
        Assert.Equal(DnsRcode.Refused, singleLabel.Rcode);
        Assert.Equal(0, remoteUpstream.Calls);
        Assert.Equal(0, localUpstream.Calls);

        DnsMessage? publicName = await router.ResolveAsync(TestDns.Query("example.test", id: 0x6703));
        Assert.NotNull(publicName);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(publicName));
        Assert.Equal(1, remoteUpstream.Calls);

        router.UpdateRouting(new DnsRoutingConfiguration(routes:
        [
            new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "home.arpa", "local"),
            new DnsPoolRouteRule(DnsDomainMatchKind.ExactDomain, "nas", "local"),
        ]));
        DnsMessage? routedLan = await router.ResolveAsync(TestDns.Query("printer.home.arpa", id: 0x6704));
        Assert.NotNull(routedLan);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(routedLan));
        DnsMessage? routedNas = await router.ResolveAsync(TestDns.Query("nas", id: 0x6705));
        Assert.NotNull(routedNas);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), AnswerAddress(routedNas));
        Assert.Equal(2, localUpstream.Calls);
        Assert.Equal(1, remoteUpstream.Calls);
    }

    private static DnsRecord Soa(string owner, uint ttl, uint minimum)
    {
        return new DnsRecord(DnsName.Parse(owner), DnsRecordType.SOA, DnsClass.IN, ttl,
            TestWire.SoaRData("ns." + owner, "hostmaster." + owner, 1, 3600, 600, 86400, minimum));
    }

    private static DnsMessage AnswerAaaa(DnsMessage query, string address, uint ttl = 60)
    {
        DnsMessage response = TestDns.Reply(query);
        response.Answers.Add(DnsRecord.CreateAaaa(query.Questions[0].Name, IPAddress.Parse(address), ttl));
        return response;
    }

    private static IPAddress AnswerAddress(DnsMessage response)
    {
        return AnswerAddressFromRecord(Assert.Single(response.Answers));
    }

    private static IPAddress AnswerAddressFromRecord(DnsRecord record)
    {
        Assert.True(record.TryGetAddress(out IPAddress? address));
        Assert.NotNull(address);
        return address;
    }
}
