using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace CNAMEBlockList.Tests
{
    /// <summary>
    /// The DNS server's Allowed zones, Blocked zones and Blocking Bypass List are only enforced by the
    /// server while its built-in blocking is enabled. These tests cover the app enforcing them itself.
    /// </summary>
    public sealed class DnsServerPolicyTests : IDisposable
    {
        #region variables

        const string TARGET = "safe.gig.net.id";

        readonly TestDnsServer _dnsServer = new TestDnsServer();
        readonly List<App> _apps = new List<App>();

        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Parse("192.168.1.50"), 34567);
        static readonly IPEndPoint _bypassClient = new IPEndPoint(IPAddress.Parse("10.20.30.40"), 34567);

        const string SyncedConfig = """
        {
          "blockingCNAME": "safe.gig.net.id.",
          "resolveBlockingCNAME": false,
          "blocked": [ "app-blocked.example" ],
          "dnsServerPolicySync": { "enabled": true, "apiToken": "test-token" }
        }
        """;

        #endregion

        #region helpers

        sealed class FakePolicySource : IDnsServerPolicySource
        {
            public Func<DnsServerPolicy> Next = () => DnsServerPolicy.Empty;
            public int FetchCount;

            public Task<DnsServerPolicy> FetchAsync(CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref FetchCount);
                return Task.FromResult(Next());
            }

            public void Dispose()
            { }
        }

        static DnsServerPolicy Policy(string[]? allowed = null, string[]? blocked = null, string[]? bypass = null)
        {
            List<NetworkAddress> networks = new List<NetworkAddress>();

            foreach (string entry in bypass ?? [])
                networks.Add(NetworkAddress.Parse(entry));

            return new DnsServerPolicy(new HashSet<string>(allowed ?? [], StringComparer.Ordinal), new HashSet<string>(blocked ?? [], StringComparer.Ordinal), networks.ToArray(), DateTime.UtcNow);
        }

        async Task<App> CreateAppAsync(string config, IDnsServerPolicySource source)
        {
            App app = new App();
            _apps.Add(app);

            app.PolicySourceFactory = _ => source;

            await app.InitializeAsync(_dnsServer, config);
            await app.ListLoadTask;

            if (app.PolicySync is not null)
                await app.PolicySync.InitialSyncTask;

            return app;
        }

        /// <summary>
        /// Mirrors DnsServer.ProcessRecursiveQueryAsync(): the allow check first, then blocking.
        /// </summary>
        static async Task<DnsDatagram?> QueryAsync(App app, string domain, IPEndPoint client, DnsResourceRecordType type = DnsResourceRecordType.A)
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(domain, type, DnsClass.IN)], null, null, null, 1232);

            if (await app.IsAllowedAsync(request, client))
                return null;

            return await app.ProcessRequestAsync(request, client);
        }

        static void AssertCName(DnsDatagram? response, string domain)
        {
            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NoError, response!.RCODE);
            Assert.Single(response.Answer);
            Assert.Equal(domain, response.Answer[0].Name);
            Assert.Equal(DnsResourceRecordType.CNAME, response.Answer[0].Type);
            Assert.Equal(TARGET, ((DnsCNAMERecordData)response.Answer[0].RDATA).Domain);
        }

        #endregion

        #region blocking bypass list

        [Fact]
        public async Task BypassClient_IsNotBlocked_OtherClientsStillAre()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(bypass: ["10.20.30.0/24"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "app-blocked.example", _bypassClient));
            AssertCName(await QueryAsync(app, "app-blocked.example", _client), "app-blocked.example");
        }

        [Fact]
        public async Task BypassSingleAddress_Matches()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(bypass: ["10.20.30.40"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "app-blocked.example", _bypassClient));
            AssertCName(await QueryAsync(app, "app-blocked.example", new IPEndPoint(IPAddress.Parse("10.20.30.41"), 1), DnsResourceRecordType.A), "app-blocked.example");
        }

        [Fact]
        public async Task BypassClient_AlsoSkipsBlockedZones()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["zone-blocked.example"], bypass: ["10.20.30.40"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "zone-blocked.example", _bypassClient));
        }

        [Fact]
        public async Task IPv4MappedClientAddress_MatchesBypassList()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(bypass: ["10.20.30.40"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            IPEndPoint mapped = new IPEndPoint(IPAddress.Parse("10.20.30.40").MapToIPv6(), 1);

            Assert.Null(await QueryAsync(app, "app-blocked.example", mapped));
        }

        #endregion

        #region allowed zones

        [Fact]
        public async Task AllowedZone_OverridesAppBlockList_IncludingSubdomains()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(allowed: ["app-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "app-blocked.example", _client));
            Assert.Null(await QueryAsync(app, "www.app-blocked.example", _client));
        }

        [Fact]
        public async Task AllowedZone_WinsOverBlockedZone()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(allowed: ["both.example"], blocked: ["both.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "both.example", _client));
        }

        [Fact]
        public async Task AllowedParentZone_CoversBlockedChild()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(allowed: ["example.net"], blocked: ["ads.example.net"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            //the DNS server treats an allowed zone as covering everything below it
            Assert.Null(await QueryAsync(app, "ads.example.net", _client));
        }

        #endregion

        #region blocked zones

        [Fact]
        public async Task BlockedZone_AnswersWithCName_IncludingSubdomains()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["custom-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            AssertCName(await QueryAsync(app, "custom-blocked.example", _client), "custom-blocked.example");
            AssertCName(await QueryAsync(app, "a.b.custom-blocked.example", _client, DnsResourceRecordType.AAAA), "a.b.custom-blocked.example");

            //unrelated names are untouched
            Assert.Null(await QueryAsync(app, "google.com", _client));
        }

        [Fact]
        public async Task BlockedZone_IsNeverNxDomain()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["custom-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            foreach (DnsResourceRecordType type in new[] { DnsResourceRecordType.A, DnsResourceRecordType.AAAA, DnsResourceRecordType.CNAME, DnsResourceRecordType.HTTPS, DnsResourceRecordType.MX, DnsResourceRecordType.DS, DnsResourceRecordType.SOA })
            {
                DnsDatagram? response = await QueryAsync(app, "custom-blocked.example", _client, type);

                Assert.NotNull(response);
                Assert.Equal(DnsResponseCode.NoError, response!.RCODE);
            }
        }

        [Fact]
        public async Task BlockedZone_ReportNamesItsOrigin()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["custom-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            DnsDatagram? txt = await QueryAsync(app, "custom-blocked.example", _client, DnsResourceRecordType.TXT);

            Assert.NotNull(txt);
            string report = ((DnsTXTRecordData)txt!.Answer[0].RDATA).GetText();

            Assert.Contains("source=cname-block-list", report);
            Assert.Contains("list=dns-server-blocked-zone", report);
            Assert.Contains("domain=custom-blocked.example", report);
        }

        [Fact]
        public async Task BlockedZone_UsesTheClientGroupTarget_AndRespectsDisabledGroups()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["custom-blocked.example"]) };

            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "resolveBlockingCNAME": false,
              "networkGroupMap": { "0.0.0.0/0": "everyone", "172.16.0.0/12": "kids", "10.0.0.0/8": "unfiltered" },
              "groups": [
                { "name": "everyone" },
                { "name": "kids", "blockingCNAME": "kids-block.gig.net.id" },
                { "name": "unfiltered", "enableBlocking": false }
              ],
              "dnsServerPolicySync": { "enabled": true, "apiToken": "test-token" }
            }
            """, source);

            AssertCName(await QueryAsync(app, "custom-blocked.example", _client), "custom-blocked.example");

            DnsDatagram? kids = await QueryAsync(app, "custom-blocked.example", new IPEndPoint(IPAddress.Parse("172.16.5.5"), 1));
            Assert.NotNull(kids);
            Assert.Equal("kids-block.gig.net.id", ((DnsCNAMERecordData)kids!.Answer[0].RDATA).Domain);

            //a group with blocking disabled is not blocked by the server's blocked zones either
            Assert.Null(await QueryAsync(app, "custom-blocked.example", new IPEndPoint(IPAddress.Parse("10.1.1.1"), 1)));
        }

        [Fact]
        public async Task BlockedZoneContainingTheTarget_NeverBlocksTheTarget()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["gig.net.id"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, TARGET, _client));
            AssertCName(await QueryAsync(app, "other.gig.net.id", _client), "other.gig.net.id");
        }

        #endregion

        #region sync lifecycle

        [Fact]
        public async Task PolicyChanges_ApplyOnTheNextSync()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy() };
            App app = await CreateAppAsync(SyncedConfig, source);

            Assert.Null(await QueryAsync(app, "later-blocked.example", _client));

            source.Next = () => Policy(blocked: ["later-blocked.example"]);
            Assert.True(await app.PolicySync!.SyncAsync());

            AssertCName(await QueryAsync(app, "later-blocked.example", _client), "later-blocked.example");
        }

        [Fact]
        public async Task FailedSync_KeepsTheLastGoodPolicy()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(bypass: ["10.20.30.40"], blocked: ["custom-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            source.Next = () => throw new DnsServerPolicyException("web console unreachable");
            Assert.False(await app.PolicySync!.SyncAsync());

            Assert.Null(await QueryAsync(app, "app-blocked.example", _bypassClient));
            AssertCName(await QueryAsync(app, "custom-blocked.example", _client), "custom-blocked.example");
            Assert.Contains("last sync failed: web console unreachable", app.PolicySync.Status);
        }

        [Fact]
        public async Task CachedPolicy_AppliesAfterRestart_EvenIfTheFirstSyncFails()
        {
            FakePolicySource first = new FakePolicySource { Next = () => Policy(bypass: ["10.20.30.40"], blocked: ["custom-blocked.example"], allowed: ["app-blocked.example"]) };
            App before = await CreateAppAsync(SyncedConfig, first);
            before.Dispose();

            //same application folder, web console not answering yet
            FakePolicySource failing = new FakePolicySource { Next = () => throw new DnsServerPolicyException("not ready") };
            App after = await CreateAppAsync(SyncedConfig, failing);

            Assert.Null(await QueryAsync(after, "app-blocked.example", _bypassClient));
            Assert.Null(await QueryAsync(after, "app-blocked.example", _client));
            AssertCName(await QueryAsync(after, "custom-blocked.example", _client), "custom-blocked.example");
        }

        [Fact]
        public async Task SyncDisabled_DoesNotFetch_AndKeepsOldBehaviour()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(allowed: ["app-blocked.example"]) };

            App app = await CreateAppAsync("""
            {
              "blockingCNAME": "safe.gig.net.id.",
              "resolveBlockingCNAME": false,
              "blocked": [ "app-blocked.example" ]
            }
            """, source);

            Assert.Null(app.PolicySync);
            Assert.Equal(0, source.FetchCount);
            AssertCName(await QueryAsync(app, "app-blocked.example", _client), "app-blocked.example");
        }

        [Fact]
        public async Task RequestPath_NeverFetches()
        {
            FakePolicySource source = new FakePolicySource { Next = () => Policy(blocked: ["custom-blocked.example"]) };
            App app = await CreateAppAsync(SyncedConfig, source);

            int afterInit = source.FetchCount;

            for (int i = 0; i < 100; i++)
                await QueryAsync(app, "custom-blocked.example", _client);

            Assert.Equal(afterInit, source.FetchCount);
        }

        #endregion

        #region config validation

        [Theory]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true } }""")]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "   " } }""")]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "t", "webServiceUrl": "not a url" } }""")]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "t", "webServiceUrl": "ftp://127.0.0.1/" } }""")]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "t", "syncIntervalSeconds": 5 } }""")]
        [InlineData("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "t", "syncAllowedZones": false, "syncBlockedZones": false, "syncBlockingBypassList": false } }""")]
        public void InvalidSyncConfig_IsRejected(string json)
        {
            using JsonDocument document = JsonDocument.Parse(json);

            Assert.ThrowsAny<Exception>(() => DnsServerPolicySyncConfig.Parse(document.RootElement));
        }

        [Fact]
        public void DisabledOrMissingSyncConfig_IsNull()
        {
            using JsonDocument missing = JsonDocument.Parse("{}");
            using JsonDocument disabled = JsonDocument.Parse("""{ "dnsServerPolicySync": { "enabled": false, "apiToken": "" } }""");

            Assert.Null(DnsServerPolicySyncConfig.Parse(missing.RootElement));
            Assert.Null(DnsServerPolicySyncConfig.Parse(disabled.RootElement));
        }

        [Fact]
        public void WebServiceUrl_GetsATrailingSlash()
        {
            using JsonDocument document = JsonDocument.Parse("""{ "dnsServerPolicySync": { "enabled": true, "apiToken": "t", "webServiceUrl": "http://127.0.0.1:5380/dns" } }""");

            DnsServerPolicySyncConfig config = DnsServerPolicySyncConfig.Parse(document.RootElement)!;

            Assert.Equal("http://127.0.0.1:5380/dns/", config.WebServiceUrl.AbsoluteUri);
            Assert.Equal("http://127.0.0.1:5380/dns/api/allowed/export", new Uri(config.WebServiceUrl, "api/allowed/export").AbsoluteUri);
        }

        #endregion

        #region parsing

        [Fact]
        public void ZoneExport_IsNormalized()
        {
            HashSet<string> zones = DnsServerWebApiPolicySource.ParseZoneExport("Example.COM\r\n\r\nsub.example.net.\n   spaced.example   \nnot a domain!!\n");

            Assert.Equal(3, zones.Count);
            Assert.Contains("example.com", zones);
            Assert.Contains("sub.example.net", zones);
            Assert.Contains("spaced.example", zones);
        }

        [Fact]
        public void BypassList_ParsesAddressesAndNetworks_SkippingInvalid()
        {
            NetworkAddress[] networks = DnsServerWebApiPolicySource.ParseBypassList("""
            { "response": { "enableBlocking": false, "blockingBypassList": [ "127.0.0.2", "192.168.10.0/24", "2001:db8::/32", "garbage" ] }, "status": "ok" }
            """);

            Assert.Equal(3, networks.Length);
        }

        [Fact]
        public void SettingsError_Throws_WithTheServerMessage()
        {
            DnsServerPolicyException ex = Assert.Throws<DnsServerPolicyException>(() => DnsServerWebApiPolicySource.ParseBypassList("""{ "status": "invalid-token", "errorMessage": "Invalid token or session expired." }"""));

            Assert.Contains("Invalid token or session expired.", ex.Message);
        }

        #endregion

        #region web api source over real HTTP

        /// <summary>
        /// A tiny HTTP server that answers the three endpoints the way the DNS server web console does,
        /// including answering an export with a JSON error body and HTTP 200 on a bad token.
        /// </summary>
        sealed class FakeWebConsole : IDisposable
        {
            readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
            readonly CancellationTokenSource _cts = new CancellationTokenSource();
            readonly string _token;

            public readonly List<string> RequestedPaths = new List<string>();

            public FakeWebConsole(string token)
            {
                _token = token;
                _listener.Start();
                _ = AcceptLoopAsync();
            }

            public string BaseUrl
            { get { return "http://127.0.0.1:" + ((IPEndPoint)_listener.LocalEndpoint).Port + "/"; } }

            async Task AcceptLoopAsync()
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;

                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    }
                    catch
                    {
                        return;
                    }

                    _ = HandleAsync(client);
                }
            }

            async Task HandleAsync(TcpClient client)
            {
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    StringBuilder header = new StringBuilder();
                    byte[] buffer = new byte[1];

                    while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                    {
                        if (await stream.ReadAsync(buffer) == 0)
                            return;

                        header.Append((char)buffer[0]);
                    }

                    string[] lines = header.ToString().Split("\r\n");
                    string path = lines[0].Split(' ')[1];
                    bool authorized = Array.Exists(lines, l => l.Equals("Authorization: Bearer " + _token, StringComparison.OrdinalIgnoreCase));

                    lock (RequestedPaths)
                        RequestedPaths.Add(path);

                    string contentType;
                    string body;

                    if (!authorized)
                    {
                        contentType = "application/json";
                        body = """{"status":"invalid-token","errorMessage":"Invalid token or session expired."}""";
                    }
                    else if (path.EndsWith("/api/allowed/export", StringComparison.Ordinal))
                    {
                        contentType = "text/plain";
                        body = "xnxx.com\r\n";
                    }
                    else if (path.EndsWith("/api/blocked/export", StringComparison.Ordinal))
                    {
                        contentType = "text/plain";
                        body = "custom-blocked.example\r\n";
                    }
                    else if (path.EndsWith("/api/settings/get", StringComparison.Ordinal))
                    {
                        contentType = "application/json";
                        body = """{"response":{"enableBlocking":false,"blockingBypassList":["127.0.0.2"]},"status":"ok"}""";
                    }
                    else
                    {
                        contentType = "application/json";
                        body = """{"status":"error","errorMessage":"not found"}""";
                    }

                    byte[] payload = Encoding.UTF8.GetBytes(body);
                    byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nContent-Length: " + payload.Length + "\r\nConnection: close\r\n\r\n");

                    await stream.WriteAsync(response);
                    await stream.WriteAsync(payload);
                }
            }

            public void Dispose()
            {
                _cts.Cancel();
                _listener.Stop();
            }
        }

        static DnsServerPolicySyncConfig ConfigFor(string baseUrl, string token)
        {
            using JsonDocument document = JsonDocument.Parse("{ \"dnsServerPolicySync\": { \"enabled\": true, \"apiToken\": \"" + token + "\", \"webServiceUrl\": \"" + baseUrl + "\" } }");

            return DnsServerPolicySyncConfig.Parse(document.RootElement)!;
        }

        [Fact]
        public async Task WebApiSource_ReadsAllThreeEndpoints_WithBearerToken()
        {
            using FakeWebConsole console = new FakeWebConsole("good-token");
            using DnsServerWebApiPolicySource source = new DnsServerWebApiPolicySource(ConfigFor(console.BaseUrl, "good-token"));

            DnsServerPolicy policy = await source.FetchAsync(CancellationToken.None);

            Assert.Contains("xnxx.com", policy.AllowedZones);
            Assert.Contains("custom-blocked.example", policy.BlockedZones);
            Assert.True(policy.IsBypassed(IPAddress.Parse("127.0.0.2")));
            Assert.False(policy.IsBypassed(IPAddress.Parse("127.0.0.1")));

            Assert.Contains("/api/allowed/export", console.RequestedPaths);
            Assert.Contains("/api/blocked/export", console.RequestedPaths);
            Assert.Contains("/api/settings/get", console.RequestedPaths);
        }

        [Fact]
        public async Task WebApiSource_BadToken_FailsInsteadOfReturningAnEmptyPolicy()
        {
            using FakeWebConsole console = new FakeWebConsole("good-token");
            using DnsServerWebApiPolicySource source = new DnsServerWebApiPolicySource(ConfigFor(console.BaseUrl, "wrong-token"));

            //the export endpoint answers HTTP 200 with a JSON error; treating that body as a zone list
            //would silently wipe every allowed zone and bypass network
            DnsServerPolicyException ex = await Assert.ThrowsAsync<DnsServerPolicyException>(() => source.FetchAsync(CancellationToken.None));

            Assert.Contains("Invalid token or session expired.", ex.Message);
        }

        [Fact]
        public async Task WebApiSource_UnreachableConsole_Fails()
        {
            int port;

            using (TcpListener probe = new TcpListener(IPAddress.Loopback, 0))
            {
                probe.Start();
                port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
            }

            using DnsServerWebApiPolicySource source = new DnsServerWebApiPolicySource(ConfigFor("http://127.0.0.1:" + port + "/", "t"));

            await Assert.ThrowsAnyAsync<Exception>(() => source.FetchAsync(CancellationToken.None));
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            foreach (App app in _apps)
                app.Dispose();

            _dnsServer.Dispose();
        }

        #endregion
    }
}
