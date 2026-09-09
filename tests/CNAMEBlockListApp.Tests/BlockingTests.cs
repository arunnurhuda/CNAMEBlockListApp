using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace CNAMEBlockList.Tests
{
    public sealed class BlockingTests : IDisposable
    {
        #region variables

        const string BLOCKING_CNAME = "safe.gig.net.id";
        const string BLOCKING_CNAME_PRESENTATION = "safe.gig.net.id.";

        readonly TestDnsServer _dnsServer = new TestDnsServer();
        readonly List<App> _apps = new List<App>();
        readonly List<string> _tempFiles = new List<string>();

        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Parse("192.168.1.50"), 34567);

        #endregion

        #region helpers

        async Task<App> CreateAppAsync(string config)
        {
            App app = new App();
            _apps.Add(app);

            await app.InitializeAsync(_dnsServer, config);
            await app.ListLoadTask;

            return app;
        }

        static DnsDatagram CreateRequest(string domain, DnsResourceRecordType type, bool edns = true)
        {
            DnsQuestionRecord question = new DnsQuestionRecord(domain, type, DnsClass.IN);

            return new DnsDatagram(1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question], null, null, null, edns ? (ushort)1232 : ushort.MinValue);
        }

        /// <summary>
        /// Mirrors how DnsServer.ProcessRecursiveQueryAsync() drives an IDnsRequestBlockingHandler:
        /// the allow check runs first and short circuits blocking entirely. A null result means the
        /// DNS server proceeds with normal resolution.
        /// </summary>
        static async Task<DnsDatagram?> QueryAsync(App app, string domain, DnsResourceRecordType type, bool edns = true)
        {
            DnsDatagram request = CreateRequest(domain, type, edns);

            if (await app.IsAllowedAsync(request, _client))
                return null; //allowed: normal DNS resolution

            return await app.ProcessRequestAsync(request, _client);
        }

        string WriteTempList(string content)
        {
            string path = Path.Combine(Path.GetTempPath(), "cnameblocklist-tests-" + Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllText(path, content);
            _tempFiles.Add(path);
            return path;
        }

        static void AssertBlockedWithCName(DnsDatagram? response, string queriedDomain, uint expectedTtl = 30)
        {
            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NoError, response!.RCODE);
            Assert.Single(response.Answer);
            Assert.Empty(response.Authority);

            DnsResourceRecord record = response.Answer[0];

            Assert.Equal(queriedDomain, record.Name);
            Assert.Equal(DnsResourceRecordType.CNAME, record.Type);
            Assert.Equal(DnsClass.IN, record.Class);
            Assert.Equal(expectedTtl, record.TTL);

            DnsCNAMERecordData cname = Assert.IsType<DnsCNAMERecordData>(record.RDATA);
            Assert.Equal(BLOCKING_CNAME, cname.Domain);
        }

        const string DefaultConfig = """
        {
          "enableBlocking": true,
          "blockingAnswerTtl": 30,
          "blockingCNAME": "safe.gig.net.id.",
          "blockListUrls": [],
          "allowListUrls": [],
          "blocked": [ "xnxx.com" ],
          "allowed": []
        }
        """;

        #endregion

        #region required test cases

        [Fact] //Test 1: blocked domain answers with the CNAME
        public async Task Test01_BlockedDomain_ReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            AssertBlockedWithCName(response, "xnxx.com");
        }

        [Fact] //Test 2: subdomain of a blocked domain answers with the CNAME at the queried name
        public async Task Test02_BlockedSubdomain_ReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "www.xnxx.com", DnsResourceRecordType.A);

            AssertBlockedWithCName(response, "www.xnxx.com");
        }

        [Fact] //Test 3: a domain that is not blocked falls through to normal resolution
        public async Task Test03_UnblockedDomain_ResolvesNormally()
        {
            App app = await CreateAppAsync(DefaultConfig);

            Assert.Null(await QueryAsync(app, "google.com", DnsResourceRecordType.A));
            Assert.Null(await QueryAsync(app, "google.com", DnsResourceRecordType.AAAA));
            Assert.Null(await QueryAsync(app, "www.google.com", DnsResourceRecordType.A));
        }

        [Fact] //Test 4: allow list always wins over the block list
        public async Task Test04_AllowListOverridesBlockList()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "allowed-domain.com", "example.com" ],
              "allowed": [ "allowed-domain.com" ]
            }
            """);

            DnsDatagram request = CreateRequest("allowed-domain.com", DnsResourceRecordType.A);

            Assert.True(await app.IsAllowedAsync(request, _client));
            Assert.Null(await QueryAsync(app, "allowed-domain.com", DnsResourceRecordType.A));

            //subdomains of the allowed entry are allowed too
            Assert.Null(await QueryAsync(app, "www.allowed-domain.com", DnsResourceRecordType.A));

            //and the other blocked entry is still blocked
            AssertBlockedWithCName(await QueryAsync(app, "example.com", DnsResourceRecordType.A), "example.com");
        }

        [Fact] //Test 5
        public async Task Test05_AQuery_ReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A), "xnxx.com");
        }

        [Fact] //Test 6
        public async Task Test06_AaaaQuery_ReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.AAAA), "xnxx.com");
        }

        [Fact] //Test 7
        public async Task Test07_CNameQuery_ReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.CNAME), "xnxx.com");
        }

        [Fact] //Test 8: "safe.gig.net.id" configured without the trailing dot still serializes as "safe.gig.net.id."
        public async Task Test08_CNameTargetWithoutTrailingDot_ProducesRootedWireName()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id",
              "blocked": [ "xnxx.com" ]
            }
            """);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);
            AssertBlockedWithCName(response, "xnxx.com");

            //round trip through the actual DNS wire format
            using MemoryStream mS = new MemoryStream();
            response!.WriteTo(mS);
            mS.Position = 0;

            DnsDatagram parsed = DnsDatagram.ReadFrom(mS);

            Assert.Single(parsed.Answer);
            DnsCNAMERecordData cname = Assert.IsType<DnsCNAMERecordData>(parsed.Answer[0].RDATA);

            //Technitium keeps names relative in memory; the presentation form adds the root label
            Assert.Equal(BLOCKING_CNAME, cname.Domain);
            Assert.Equal(BLOCKING_CNAME_PRESENTATION, cname.Domain + ".");
        }

        #endregion

        #region CNAME target normalization

        [Theory]
        [InlineData("safe.gig.net.id.", "safe.gig.net.id")]
        [InlineData("safe.gig.net.id", "safe.gig.net.id")]
        [InlineData("  safe.gig.net.id.  ", "safe.gig.net.id")]
        [InlineData("SAFE.Gig.NET.ID.", "safe.gig.net.id")]
        [InlineData("safe.gig.net.id..", "safe.gig.net.id")]
        [InlineData("block.example.co.uk.", "block.example.co.uk")]
        public void Normalize_ValidHostnames(string input, string expected)
        {
            CNameTarget target = CNameTarget.Parse(input, "blockingCNAME");

            Assert.Equal(expected, target.Name);
            Assert.Equal(expected + ".", target.PresentationName);
            Assert.Equal(expected, target.RecordData.Domain);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData(".")]
        [InlineData("..")]
        [InlineData(".safe.gig.net.id")]
        [InlineData("safe..gig.net.id")]
        [InlineData("safe.gig .net.id")]
        [InlineData("*.gig.net.id")]
        [InlineData("192.0.2.1")]
        [InlineData("safe.gig.net.id/path")]
        public void Normalize_RejectsInvalidHostnames(string input)
        {
            Assert.ThrowsAny<Exception>(() => CNameTarget.Parse(input, "blockingCNAME"));
        }

        [Fact]
        public async Task InvalidBlockingCName_FailsInitialize()
        {
            App app = new App();
            _apps.Add(app);

            await Assert.ThrowsAnyAsync<Exception>(() => app.InitializeAsync(_dnsServer, """{ "blockingCNAME": "safe..gig.net.id" }"""));
        }

        #endregion

        #region query types

        [Theory]
        [InlineData(DnsResourceRecordType.A)]
        [InlineData(DnsResourceRecordType.AAAA)]
        [InlineData(DnsResourceRecordType.CNAME)]
        [InlineData(DnsResourceRecordType.HTTPS)]
        [InlineData(DnsResourceRecordType.SVCB)]
        [InlineData(DnsResourceRecordType.MX)]
        [InlineData(DnsResourceRecordType.ANY)]
        public async Task BlockedQueryTypes_ReturnCName(DnsResourceRecordType type)
        {
            App app = await CreateAppAsync(DefaultConfig);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", type), "xnxx.com");
        }

        [Fact]
        public async Task SoaAndNsQueries_DoNotReturnCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? soa = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.SOA);
            Assert.NotNull(soa);
            Assert.Equal(DnsResponseCode.NoError, soa!.RCODE);
            Assert.Single(soa.Answer);
            Assert.Equal(DnsResourceRecordType.SOA, soa.Answer[0].Type);

            DnsDatagram? ns = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.NS);
            Assert.NotNull(ns);
            Assert.Single(ns!.Answer);
            Assert.Equal(DnsResourceRecordType.NS, ns.Answer[0].Type);

            //NS for a subdomain of the blocked zone is a NODATA referral, not a CNAME
            DnsDatagram? subNs = await QueryAsync(app, "www.xnxx.com", DnsResourceRecordType.NS);
            Assert.NotNull(subNs);
            Assert.Empty(subNs!.Answer);
            Assert.Single(subNs.Authority);
            Assert.Equal(DnsResourceRecordType.SOA, subNs.Authority[0].Type);
        }

        [Fact]
        public async Task DsQuery_NeverReturnsCName()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.DS);

            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NoError, response!.RCODE);
            Assert.Empty(response.Answer);
            Assert.Single(response.Authority);
            Assert.Equal(DnsResourceRecordType.SOA, response.Authority[0].Type);
        }

        [Fact]
        public async Task TxtQuery_ReturnsBlockingReport()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.TXT);

            Assert.NotNull(response);
            Assert.Single(response!.Answer);
            Assert.Equal(DnsResourceRecordType.TXT, response.Answer[0].Type);

            DnsTXTRecordData txt = Assert.IsType<DnsTXTRecordData>(response.Answer[0].RDATA);
            Assert.Contains("domain=xnxx.com", txt.GetText());
            Assert.Contains("cname=" + BLOCKING_CNAME_PRESENTATION, txt.GetText());
        }

        [Fact]
        public async Task TxtQuery_ReturnsCName_WhenReportDisabled()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "allowTxtBlockingReport": false,
              "blocked": [ "xnxx.com" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.TXT), "xnxx.com");
        }

        #endregion

        #region blocking CNAME target resolution (AdGuard Home style rewrite)

        [Fact]
        public async Task AddressQuery_ReturnsCNamePlusResolvedAddress()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.10"))));

            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.AAAA,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.AAAA, DnsClass.IN, 3600, new DnsAAAARecordData(IPAddress.Parse("2001:db8::10"))));

            App app = await CreateAppAsync(DefaultConfig);

            //A query: CNAME + the block page address, so the client needs no second lookup
            DnsDatagram? a = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(a);
            Assert.Equal(DnsResponseCode.NoError, a!.RCODE);
            Assert.Equal(2, a.Answer.Count);

            Assert.Equal("xnxx.com", a.Answer[0].Name);
            Assert.Equal(DnsResourceRecordType.CNAME, a.Answer[0].Type);
            Assert.Equal(BLOCKING_CNAME, ((DnsCNAMERecordData)a.Answer[0].RDATA).Domain);

            Assert.Equal(BLOCKING_CNAME, a.Answer[1].Name);
            Assert.Equal(DnsResourceRecordType.A, a.Answer[1].Type);
            Assert.Equal(IPAddress.Parse("203.0.113.10"), ((DnsARecordData)a.Answer[1].RDATA).Address);

            //the appended record uses the blocking answer TTL, not the upstream TTL
            Assert.Equal(30u, a.Answer[1].TTL);

            //AAAA query gets the v6 address
            DnsDatagram? aaaa = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.AAAA);

            Assert.NotNull(aaaa);
            Assert.Equal(2, aaaa!.Answer.Count);
            Assert.Equal(DnsResourceRecordType.AAAA, aaaa.Answer[1].Type);
            Assert.Equal(IPAddress.Parse("2001:db8::10"), ((DnsAAAARecordData)aaaa.Answer[1].RDATA).Address);

            //a subdomain gets the same treatment, anchored at the queried name
            DnsDatagram? sub = await QueryAsync(app, "www.xnxx.com", DnsResourceRecordType.A);
            Assert.NotNull(sub);
            Assert.Equal(2, sub!.Answer.Count);
            Assert.Equal("www.xnxx.com", sub.Answer[0].Name);
            Assert.Equal(DnsResourceRecordType.A, sub.Answer[1].Type);
        }

        [Fact]
        public async Task NonAddressQueries_StillGetTheBareCName()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.10"))));

            App app = await CreateAppAsync(DefaultConfig);

            //an address is only meaningful for A/AAAA; other types keep ANCOUNT=1
            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.CNAME), "xnxx.com");
            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.HTTPS), "xnxx.com");
        }

        [Fact]
        public async Task MultipleAddresses_AreAllReturned()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.10"))),
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.11"))));

            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? a = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(a);
            Assert.Equal(3, a!.Answer.Count);
            Assert.Equal(DnsResourceRecordType.CNAME, a.Answer[0].Type);
            Assert.Equal(DnsResourceRecordType.A, a.Answer[1].Type);
            Assert.Equal(DnsResourceRecordType.A, a.Answer[2].Type);
        }

        [Fact]
        public async Task TargetResolvingThroughItsOwnCName_KeepsAValidChain()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.CNAME, DnsClass.IN, 3600, new DnsCNAMERecordData("edge.gig.net.id")),
                new DnsResourceRecord("edge.gig.net.id", DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.20"))));

            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? a = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(a);
            Assert.Equal(3, a!.Answer.Count);

            //xnxx.com CNAME safe.gig.net.id CNAME edge.gig.net.id A 203.0.113.20
            Assert.Equal("xnxx.com", a.Answer[0].Name);
            Assert.Equal(BLOCKING_CNAME, ((DnsCNAMERecordData)a.Answer[0].RDATA).Domain);
            Assert.Equal(BLOCKING_CNAME, a.Answer[1].Name);
            Assert.Equal("edge.gig.net.id", ((DnsCNAMERecordData)a.Answer[1].RDATA).Domain);
            Assert.Equal("edge.gig.net.id", a.Answer[2].Name);
            Assert.Equal(DnsResourceRecordType.A, a.Answer[2].Type);
        }

        [Fact]
        public async Task UnresolvableTarget_FallsBackToCNameOnly_NeverNxDomain()
        {
            //no direct answer registered: resolution yields nothing
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? a = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            AssertBlockedWithCName(a, "xnxx.com");
            Assert.Equal(DnsResponseCode.NoError, a!.RCODE);
        }

        [Fact]
        public async Task ResolveBlockingCNameDisabled_KeepsAnswerCountAtOne()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.10"))));

            App app = await CreateAppAsync("""
            {
              "resolveBlockingCNAME": false,
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A), "xnxx.com");
            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.AAAA), "xnxx.com");

            //and the app must not have queried the DNS server at all
            Assert.Equal(0, _dnsServer.DirectQueryCount);
        }

        [Fact]
        public async Task TargetResolution_HappensOffTheRequestPath()
        {
            _dnsServer.SetDirectAnswer(BLOCKING_CNAME, DnsResourceRecordType.A,
                new DnsResourceRecord(BLOCKING_CNAME, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.10"))));

            App app = await CreateAppAsync(DefaultConfig);

            int afterInit = _dnsServer.DirectQueryCount;
            Assert.True(afterInit > 0, "the target should have been resolved during initialization");

            for (int i = 0; i < 50; i++)
                await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            //serving 50 blocked queries must not have triggered a single resolution
            Assert.Equal(afterInit, _dnsServer.DirectQueryCount);
        }

        [Fact]
        public async Task PerGroupTarget_ResolvesItsOwnAddress()
        {
            _dnsServer.SetDirectAnswer("kids-block.gig.net.id", DnsResourceRecordType.A,
                new DnsResourceRecord("kids-block.gig.net.id", DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("203.0.113.44"))));

            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "networkGroupMap": { "0.0.0.0/0": "kids" },
              "groups": [
                { "name": "kids", "blockingCNAME": "kids-block.gig.net.id", "blocked": [ "xnxx.com" ] }
              ]
            }
            """);

            DnsDatagram? a = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(a);
            Assert.Equal(2, a!.Answer.Count);
            Assert.Equal("kids-block.gig.net.id", ((DnsCNAMERecordData)a.Answer[0].RDATA).Domain);
            Assert.Equal(IPAddress.Parse("203.0.113.44"), ((DnsARecordData)a.Answer[1].RDATA).Address);
        }

        #endregion

        #region config

        [Fact]
        public async Task BlockingAnswerTtl_IsConfigurable()
        {
            App app = await CreateAppAsync("""
            {
              "blockingAnswerTtl": 300,
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A), "xnxx.com", 300);
        }

        [Fact]
        public async Task AppPreference_DefaultsAheadOfAppsThatDeclareNone()
        {
            App app = await CreateAppAsync(DefaultConfig);

            //DnsApplicationManager.CompareApps() treats an app without IDnsApplicationPreference as
            //100 and sorts ascending, so this app must be lower to be tried first
            Assert.IsAssignableFrom<DnsServerCore.ApplicationCommon.IDnsApplicationPreference>(app);
            Assert.Equal(10, app.Preference);
            Assert.True(app.Preference < 100);
        }

        [Fact]
        public async Task AppPreference_IsConfigurable()
        {
            App app = await CreateAppAsync("""
            {
              "appPreference": 3,
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ]
            }
            """);

            Assert.Equal(3, app.Preference);
        }

        [Fact]
        public async Task AppPreference_OutOfRangeIsRejected()
        {
            App app = new App();
            _apps.Add(app);

            await Assert.ThrowsAnyAsync<Exception>(() => app.InitializeAsync(_dnsServer, """{ "appPreference": 300 }"""));
        }

        [Fact]
        public async Task BlockedAnswer_IsNeverNxDomain()
        {
            App app = await CreateAppAsync(DefaultConfig);

            //every query type must come back NOERROR; NXDOMAIN would break the block page for A/AAAA
            foreach (DnsResourceRecordType type in new[]
            {
                DnsResourceRecordType.A, DnsResourceRecordType.AAAA, DnsResourceRecordType.CNAME,
                DnsResourceRecordType.HTTPS, DnsResourceRecordType.SVCB, DnsResourceRecordType.TXT,
                DnsResourceRecordType.MX, DnsResourceRecordType.NS, DnsResourceRecordType.SOA,
                DnsResourceRecordType.DS, DnsResourceRecordType.PTR, DnsResourceRecordType.SRV,
                DnsResourceRecordType.ANY
            })
            {
                foreach (string name in new[] { "xnxx.com", "www.xnxx.com", "a.b.c.xnxx.com" })
                {
                    DnsDatagram? response = await QueryAsync(app, name, type);

                    Assert.NotNull(response);
                    Assert.NotEqual(DnsResponseCode.NxDomain, response!.RCODE);
                    Assert.Equal(DnsResponseCode.NoError, response.RCODE);

                    //A and AAAA must additionally always carry the CNAME, never an empty answer
                    if ((type == DnsResourceRecordType.A) || (type == DnsResourceRecordType.AAAA))
                    {
                        Assert.Single(response.Answer);
                        Assert.Equal(DnsResourceRecordType.CNAME, response.Answer[0].Type);
                    }
                }
            }
        }

        [Fact]
        public async Task RecursionAvailableFlag_DefaultsOffAndIsConfigurable()
        {
            //default matches what the DNS server's own built-in blocking emits
            App off = await CreateAppAsync(DefaultConfig);
            DnsDatagram? a = await QueryAsync(off, "xnxx.com", DnsResourceRecordType.A);
            Assert.NotNull(a);
            Assert.False(a!.RecursionAvailable);
            Assert.True(a.RecursionDesired);

            App on = await CreateAppAsync("""
            {
              "setRecursionAvailable": true,
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ]
            }
            """);

            DnsDatagram? b = await QueryAsync(on, "xnxx.com", DnsResourceRecordType.A);
            Assert.NotNull(b);
            Assert.True(b!.RecursionAvailable);
            AssertBlockedWithCName(b, "xnxx.com");

            //the TXT blocking report carries the same flag
            DnsDatagram? txt = await QueryAsync(on, "xnxx.com", DnsResourceRecordType.TXT);
            Assert.NotNull(txt);
            Assert.True(txt!.RecursionAvailable);
        }

        [Fact]
        public async Task EnableBlockingFalse_DisablesEverything()
        {
            App app = await CreateAppAsync("""
            {
              "enableBlocking": false,
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ]
            }
            """);

            Assert.Null(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A));
        }

        [Fact]
        public async Task ExtendedDnsError_IsAttachedWhenClientUsesEdns()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A, edns: true);

            Assert.NotNull(response);
            Assert.NotNull(response!.EDNS);

            bool found = false;

            foreach (EDnsOption option in response.EDNS!.Options)
            {
                if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                {
                    EDnsExtendedDnsErrorOptionData ede = Assert.IsType<EDnsExtendedDnsErrorOptionData>(option.Data);
                    Assert.Equal(EDnsExtendedDnsErrorCode.Blocked, ede.InfoCode);
                    Assert.Contains("domain=xnxx.com", ede.ExtraText);
                    found = true;
                }
            }

            Assert.True(found, "Blocked response is missing the Extended DNS Error option.");
        }

        [Fact]
        public async Task NonEdnsClient_GetsNoEdnsInResponse()
        {
            App app = await CreateAppAsync(DefaultConfig);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A, edns: false);

            AssertBlockedWithCName(response, "xnxx.com");
            Assert.Null(response!.EDNS);
        }

        [Fact]
        public async Task PerGroupBlockingCName_IsUsed()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "networkGroupMap": { "0.0.0.0/0": "kids" },
              "groups": [
                {
                  "name": "kids",
                  "blockingCNAME": "kids-block.gig.net.id",
                  "blocked": [ "xnxx.com" ]
                }
              ]
            }
            """);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(response);
            DnsCNAMERecordData cname = Assert.IsType<DnsCNAMERecordData>(response!.Answer[0].RDATA);
            Assert.Equal("kids-block.gig.net.id", cname.Domain);
        }

        [Fact]
        public async Task PerBlockListUrlBlockingCName_IsUsed()
        {
            string listPath = WriteTempList("xnxx.com\n");

            App app = await CreateAppAsync($$"""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blockListUrls": [
                { "url": "{{new Uri(listPath).AbsoluteUri}}", "blockingCNAME": "url-block.gig.net.id." }
              ]
            }
            """);

            DnsDatagram? response = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);

            Assert.NotNull(response);
            DnsCNAMERecordData cname = Assert.IsType<DnsCNAMERecordData>(response!.Answer[0].RDATA);
            Assert.Equal("url-block.gig.net.id", cname.Domain);
        }

        [Fact]
        public async Task NetworkGroupMap_SelectsGroupByClientAddress()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "networkGroupMap": {
                "0.0.0.0/0": "everyone",
                "10.0.0.0/8": "bypass"
              },
              "groups": [
                { "name": "everyone", "blocked": [ "xnxx.com" ] },
                { "name": "bypass", "enableBlocking": false, "blocked": [ "xnxx.com" ] }
              ]
            }
            """);

            DnsDatagram request = CreateRequest("xnxx.com", DnsResourceRecordType.A);

            //192.168.1.50 falls in 0.0.0.0/0 -> "everyone" -> blocked
            Assert.NotNull(await app.ProcessRequestAsync(request, _client));

            //10.1.2.3 matches the longer 10.0.0.0/8 prefix -> "bypass" -> not blocked
            Assert.Null(await app.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Parse("10.1.2.3"), 5555)));
        }

        #endregion

        #region block list update scheduling

        [Fact]
        public void NotModifiedCheck_ResetsTheFullInterval()
        {
            DateTime now = new DateTime(2026, 8, 28, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan interval = TimeSpan.FromHours(24);
            TimeSpan retry = TimeSpan.FromMinutes(15);

            //regression: a check that found no change used to leave the schedule untouched, so the
            //60 second timer re-checked the origin every minute forever
            Assert.Equal(now.AddHours(24), App.GetNextCheckTime(now, failed: false, interval, retry));
        }

        [Fact]
        public void FailedCheck_RetriesAfterTheRetryInterval()
        {
            DateTime now = new DateTime(2026, 8, 28, 12, 0, 0, DateTimeKind.Utc);

            Assert.Equal(now.AddMinutes(15), App.GetNextCheckTime(now, failed: true, TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)));
        }

        [Fact]
        public void FailedCheck_NeverRetriesSlowerThanTheNormalInterval()
        {
            DateTime now = new DateTime(2026, 8, 28, 12, 0, 0, DateTimeKind.Utc);

            //a retry interval longer than the update interval must not delay the next check
            Assert.Equal(now.AddMinutes(5), App.GetNextCheckTime(now, failed: true, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(60)));
        }

        [Fact]
        public async Task UnchangedList_ReportsNotModified_NotFailed()
        {
            string listPath = WriteTempList("stays-the-same.example\n");
            Uri listUrl = new Uri(listPath);

            App app = await CreateAppAsync($$"""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blockListUrls": [ "{{listUrl.AbsoluteUri}}" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "stays-the-same.example", DnsResourceRecordType.A), "stays-the-same.example");

            BlockList list = app.AllBlockListZones[listUrl];

            //the source file has not changed, so this is a successful check with nothing to download
            Assert.Equal(ListUpdateResult.NotModified, await list.UpdateAsync());

            //touching the source makes the next check download it
            File.SetLastWriteTimeUtc(listPath, DateTime.UtcNow.AddMinutes(1));
            Assert.Equal(ListUpdateResult.Downloaded, await list.UpdateAsync());
        }

        [Fact]
        public async Task UnreachableList_ReportsFailed_AndKeepsServing()
        {
            //a URL that cannot be read: the app must keep answering, not throw
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "xnxx.com" ],
              "blockListUrls": [ "file:///nonexistent-cnameblocklist-test/list.txt" ]
            }
            """);

            BlockList list = app.AllBlockListZones[new Uri("file:///nonexistent-cnameblocklist-test/list.txt")];

            Assert.Equal(ListUpdateResult.Failed, await list.UpdateAsync());

            //the inline block list still works despite the broken URL
            AssertBlockedWithCName(await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A), "xnxx.com");
        }

        [Fact]
        public async Task RetryInterval_IsValidated()
        {
            App app = new App();
            _apps.Add(app);

            await Assert.ThrowsAnyAsync<Exception>(() => app.InitializeAsync(_dnsServer, """{ "blockListUrlRetryIntervalMinutes": 0 }"""));
        }

        [Fact]
        public async Task UpdateInterval_IsValidated()
        {
            App app = new App();
            _apps.Add(app);

            await Assert.ThrowsAnyAsync<Exception>(() => app.InitializeAsync(_dnsServer, """{ "blockListUrlUpdateIntervalHours": 0, "blockListUrlUpdateIntervalMinutes": 0 }"""));
        }

        #endregion

        #region block list files

        [Fact]
        public async Task BlockListUrl_LoadsHostsFileAndPlainDomains()
        {
            string listPath = WriteTempList("""
            # comment line
            0.0.0.0 blocked-hosts.com
            127.0.0.1 localhost
            plain-domain.com
            *.wildcard-domain.com
            BLOCKED-UPPER.COM
            not a valid domain!!
            """);

            App app = await CreateAppAsync($$"""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blockListUrls": [ "{{new Uri(listPath).AbsoluteUri}}" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "blocked-hosts.com", DnsResourceRecordType.A), "blocked-hosts.com");
            AssertBlockedWithCName(await QueryAsync(app, "plain-domain.com", DnsResourceRecordType.A), "plain-domain.com");

            //"*.wildcard-domain.com" is stored as the parent zone, so the apex and subdomains match
            AssertBlockedWithCName(await QueryAsync(app, "wildcard-domain.com", DnsResourceRecordType.A), "wildcard-domain.com");
            AssertBlockedWithCName(await QueryAsync(app, "a.b.wildcard-domain.com", DnsResourceRecordType.A), "a.b.wildcard-domain.com");

            //list entries are case folded
            AssertBlockedWithCName(await QueryAsync(app, "blocked-upper.com", DnsResourceRecordType.A), "blocked-upper.com");

            //"localhost" and invalid lines are skipped
            Assert.Null(await QueryAsync(app, "localhost", DnsResourceRecordType.A));
            Assert.Null(await QueryAsync(app, "google.com", DnsResourceRecordType.A));
        }

        [Fact]
        public async Task AllowListUrl_OverridesBlockListUrl()
        {
            string blockPath = WriteTempList("blocked.example\nalso-blocked.example\n");
            string allowPath = WriteTempList("blocked.example\n");

            App app = await CreateAppAsync($$"""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blockListUrls": [ "{{new Uri(blockPath).AbsoluteUri}}" ],
              "allowListUrls": [ "{{new Uri(allowPath).AbsoluteUri}}" ]
            }
            """);

            Assert.Null(await QueryAsync(app, "blocked.example", DnsResourceRecordType.A));
            Assert.Null(await QueryAsync(app, "sub.blocked.example", DnsResourceRecordType.A));

            AssertBlockedWithCName(await QueryAsync(app, "also-blocked.example", DnsResourceRecordType.A), "also-blocked.example");
        }

        [Fact]
        public async Task RegexBlockList_Matches()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blockedRegex": [ "^ads\\." ],
              "allowedRegex": [ "^ads\\.allowed\\." ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "ads.example.com", DnsResourceRecordType.A), "ads.example.com");
            Assert.Null(await QueryAsync(app, "ads.allowed.example.com", DnsResourceRecordType.A));
            Assert.Null(await QueryAsync(app, "www.example.com", DnsResourceRecordType.A));
        }

        [Fact]
        public async Task AdblockList_BlocksAndAllows()
        {
            string listPath = WriteTempList("""
            ! title: test list
            ||adblocked.example^
            ||adblocked-plain.example
            @@||exception.adblocked.example^
            """);

            App app = await CreateAppAsync($$"""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "adblockListUrls": [ "{{new Uri(listPath).AbsoluteUri}}" ]
            }
            """);

            AssertBlockedWithCName(await QueryAsync(app, "adblocked.example", DnsResourceRecordType.A), "adblocked.example");
            AssertBlockedWithCName(await QueryAsync(app, "adblocked-plain.example", DnsResourceRecordType.A), "adblocked-plain.example");
            Assert.Null(await QueryAsync(app, "exception.adblocked.example", DnsResourceRecordType.A));
        }

        #endregion

        #region loop protection

        [Fact]
        public async Task BlockingCNameTarget_IsNeverBlocked()
        {
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "blocked": [ "gig.net.id" ]
            }
            """);

            //the target and anything below it bypasses blocking so the block page always resolves
            Assert.Null(await QueryAsync(app, "safe.gig.net.id", DnsResourceRecordType.A));
            Assert.Null(await QueryAsync(app, "www.safe.gig.net.id", DnsResourceRecordType.A));

            //the rest of the blocked zone is still blocked
            AssertBlockedWithCName(await QueryAsync(app, "gig.net.id", DnsResourceRecordType.A), "gig.net.id");
            AssertBlockedWithCName(await QueryAsync(app, "other.gig.net.id", DnsResourceRecordType.A), "other.gig.net.id");
        }

        [Fact]
        public async Task SelfReferencingCName_IsNotEmitted()
        {
            //protection deliberately turned off to exercise the loop guard in the answer builder
            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "protectBlockingCNAMETarget": false,
              "blocked": [ "safe.gig.net.id" ]
            }
            """);

            DnsDatagram? response = await QueryAsync(app, "safe.gig.net.id", DnsResourceRecordType.A);

            Assert.NotNull(response);
            Assert.Empty(response!.Answer);
            Assert.Single(response.Authority);
            Assert.Equal(DnsResourceRecordType.SOA, response.Authority[0].Type);
        }

        #endregion

        #region concurrency

        [Fact]
        public async Task ConcurrentQueriesDuringReload_AreSafe()
        {
            App app = await CreateAppAsync(DefaultConfig);

            using System.Threading.CancellationTokenSource cts = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(5));

            List<Task> readers = new List<Task>();

            for (int i = 0; i < 8; i++)
            {
                readers.Add(Task.Run(async delegate ()
                {
                    while (!cts.IsCancellationRequested)
                    {
                        DnsDatagram? blocked = await QueryAsync(app, "xnxx.com", DnsResourceRecordType.A);
                        Assert.NotNull(blocked);
                        Assert.Single(blocked!.Answer);
                        Assert.Equal(DnsResourceRecordType.CNAME, blocked.Answer[0].Type);

                        Assert.Null(await QueryAsync(app, "google.com", DnsResourceRecordType.A));
                    }
                }));
            }

            //hammer the config reload path while the readers run
            Task writer = Task.Run(async delegate ()
            {
                for (int i = 0; i < 40; i++)
                {
                    await app.InitializeAsync(_dnsServer, DefaultConfig);
                    await Task.Yield();
                }

                cts.Cancel();
            });

            await writer;
            await Task.WhenAll(readers);
        }

        #endregion

        #region shipped default config

        [Fact]
        public async Task ShippedDefaultConfig_IsValidAndUsesTheExpectedDefaults()
        {
            string configPath = Path.Combine(AppContext.BaseDirectory, "dnsApp.config");
            Assert.True(File.Exists(configPath), "dnsApp.config was not copied next to the test assembly.");

            string config = await File.ReadAllTextAsync(configPath);

            //parse the config directly instead of calling InitializeAsync so the test never downloads
            //the real TrustPositif list
            using System.Text.Json.JsonDocument jsonDocument = System.Text.Json.JsonDocument.Parse(config, new System.Text.Json.JsonDocumentOptions() { CommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true });

            AppConfig appConfig = new AppConfig(_dnsServer, jsonDocument.RootElement);

            Assert.True(appConfig.EnableBlocking);
            Assert.Equal(30u, appConfig.BlockingAnswerTtl);
            Assert.Equal(BLOCKING_CNAME, appConfig.CNameTarget.Name);
            Assert.Equal(BLOCKING_CNAME_PRESENTATION, appConfig.CNameTarget.PresentationName);
            Assert.Single(appConfig.Groups);

            Group group = Assert.Single(appConfig.Groups).Value;
            Assert.Single(group.BlockListUrls);
            Assert.Equal("https://trustpositif.komdigi.go.id/assets/db/domains_isp", group.BlockListUrls[0].Uri!.AbsoluteUri);

            //no explicit networkGroupMap: the single group must still apply to every client
            Assert.Equal(2, appConfig.NetworkGroupMap.Count);
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            foreach (App app in _apps)
                app.Dispose();

            foreach (string file in _tempFiles)
            {
                try
                {
                    File.Delete(file);
                }
                catch
                { }
            }

            _dnsServer.Dispose();
        }

        #endregion
    }
}
