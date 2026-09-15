/*
CNAMEBlockListApp - a Technitium DNS Server application
Copyright (C) 2026

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using DnsServerCore.ApplicationCommon;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.Net;

namespace CNAMEBlockList
{
    /// <summary>
    /// An immutable snapshot of the DNS server's own Allowed zones, Blocked zones and Blocking Bypass
    /// List, as configured in the web console.
    /// </summary>
    /// <remarks>
    /// The DNS server only enforces those three settings inside <c>if (_enableBlocking)</c> in
    /// <c>DnsServer.IsAllowedAsync()</c> and <c>DnsServer.ProcessBlockedQueryAsync()</c>. Built-in
    /// blocking has to stay disabled for this app's CNAME answers to be reached at all, which would
    /// otherwise silently switch all three off. This snapshot lets the app enforce them itself.
    /// </remarks>
    sealed class DnsServerPolicy
    {
        #region variables

        public static readonly DnsServerPolicy Empty = new DnsServerPolicy(new HashSet<string>(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal), [], DateTime.MinValue);

        readonly HashSet<string> _allowedZones;
        readonly HashSet<string> _blockedZones;
        readonly NetworkAddress[] _bypassNetworks;
        readonly DateTime _syncedOn;

        #endregion

        #region constructor

        public DnsServerPolicy(HashSet<string> allowedZones, HashSet<string> blockedZones, NetworkAddress[] bypassNetworks, DateTime syncedOn)
        {
            _allowedZones = allowedZones;
            _blockedZones = blockedZones;
            _bypassNetworks = bypassNetworks;
            _syncedOn = syncedOn;
        }

        #endregion

        #region public

        /// <summary>
        /// Same test as the DNS server's Blocking Bypass List: the client address is inside any listed
        /// IP address or network.
        /// </summary>
        public bool IsBypassed(IPAddress address)
        {
            if (_bypassNetworks.Length == 0)
                return false;

            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            foreach (NetworkAddress network in _bypassNetworks)
            {
                if (network.Contains(address))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// A zone covers itself and every name below it, the same as the DNS server's Allowed zones.
        /// </summary>
        /// <param name="domain">The lower cased query domain name.</param>
        public bool IsAllowed(string domain, out string? zone)
        {
            return App.IsZoneFound(_allowedZones, domain, out zone);
        }

        /// <param name="domain">The lower cased query domain name.</param>
        public bool IsBlocked(string domain, out string? zone)
        {
            return App.IsZoneFound(_blockedZones, domain, out zone);
        }

        #endregion

        #region properties

        public IReadOnlyCollection<string> AllowedZones
        { get { return _allowedZones; } }

        public IReadOnlyCollection<string> BlockedZones
        { get { return _blockedZones; } }

        public IReadOnlyList<NetworkAddress> BypassNetworks
        { get { return _bypassNetworks; } }

        public DateTime SyncedOn
        { get { return _syncedOn; } }

        #endregion
    }

    /// <summary>
    /// Settings for reading the DNS server's own Allowed / Blocked / Bypass configuration.
    /// </summary>
    sealed class DnsServerPolicySyncConfig
    {
        #region variables

        public const int MIN_SYNC_INTERVAL_SECONDS = 10;

        readonly Uri _webServiceUrl;
        readonly string _apiToken;
        readonly TimeSpan _syncInterval;
        readonly bool _syncAllowedZones;
        readonly bool _syncBlockedZones;
        readonly bool _syncBlockingBypassList;
        readonly bool _ignoreCertificateErrors;

        #endregion

        #region constructor

        private DnsServerPolicySyncConfig(Uri webServiceUrl, string apiToken, TimeSpan syncInterval, bool syncAllowedZones, bool syncBlockedZones, bool syncBlockingBypassList, bool ignoreCertificateErrors)
        {
            _webServiceUrl = webServiceUrl;
            _apiToken = apiToken;
            _syncInterval = syncInterval;
            _syncAllowedZones = syncAllowedZones;
            _syncBlockedZones = syncBlockedZones;
            _syncBlockingBypassList = syncBlockingBypassList;
            _ignoreCertificateErrors = ignoreCertificateErrors;
        }

        #endregion

        #region static

        /// <summary>
        /// Reads the optional "dnsServerPolicySync" object. Returns <c>null</c> when it is absent or
        /// disabled.
        /// </summary>
        public static DnsServerPolicySyncConfig? Parse(JsonElement jsonConfig)
        {
            if (!jsonConfig.TryGetProperty("dnsServerPolicySync", out JsonElement json) || (json.ValueKind != JsonValueKind.Object))
                return null;

            if (!json.GetPropertyValue("enabled", false))
                return null;

            string? url = json.GetPropertyValue("webServiceUrl", "http://127.0.0.1:5380/");

            if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out Uri? webServiceUrl) || ((webServiceUrl.Scheme != Uri.UriSchemeHttp) && (webServiceUrl.Scheme != Uri.UriSchemeHttps)))
                throw new InvalidOperationException("The 'dnsServerPolicySync.webServiceUrl' config property must be an absolute http or https URL of the DNS server web console, e.g. http://127.0.0.1:5380/");

            //relative API paths are resolved against the base, which needs a trailing slash
            if (!webServiceUrl.AbsolutePath.EndsWith('/'))
                webServiceUrl = new Uri(webServiceUrl.AbsoluteUri + "/");

            string? apiToken = json.GetPropertyValue("apiToken", (string?)null);

            if (string.IsNullOrWhiteSpace(apiToken))
                throw new InvalidOperationException("The 'dnsServerPolicySync.apiToken' config property is required when dnsServerPolicySync is enabled. Create one in the web console under Administration > Sessions > Create Token.");

            int intervalSeconds = json.GetPropertyValue("syncIntervalSeconds", 60);

            if (intervalSeconds < MIN_SYNC_INTERVAL_SECONDS)
                throw new InvalidOperationException("The 'dnsServerPolicySync.syncIntervalSeconds' config property must be at least " + MIN_SYNC_INTERVAL_SECONDS + ".");

            bool syncAllowedZones = json.GetPropertyValue("syncAllowedZones", true);
            bool syncBlockedZones = json.GetPropertyValue("syncBlockedZones", true);
            bool syncBlockingBypassList = json.GetPropertyValue("syncBlockingBypassList", true);

            if (!syncAllowedZones && !syncBlockedZones && !syncBlockingBypassList)
                throw new InvalidOperationException("dnsServerPolicySync is enabled but syncAllowedZones, syncBlockedZones and syncBlockingBypassList are all false.");

            return new DnsServerPolicySyncConfig(webServiceUrl, apiToken.Trim(), TimeSpan.FromSeconds(intervalSeconds), syncAllowedZones, syncBlockedZones, syncBlockingBypassList, json.GetPropertyValue("ignoreCertificateErrors", false));
        }

        #endregion

        #region properties

        public Uri WebServiceUrl
        { get { return _webServiceUrl; } }

        public string ApiToken
        { get { return _apiToken; } }

        public TimeSpan SyncInterval
        { get { return _syncInterval; } }

        public bool SyncAllowedZones
        { get { return _syncAllowedZones; } }

        public bool SyncBlockedZones
        { get { return _syncBlockedZones; } }

        public bool SyncBlockingBypassList
        { get { return _syncBlockingBypassList; } }

        public bool IgnoreCertificateErrors
        { get { return _ignoreCertificateErrors; } }

        #endregion
    }

    sealed class DnsServerPolicyException : Exception
    {
        public DnsServerPolicyException(string message)
            : base(message)
        { }
    }

    /// <summary>
    /// Where a <see cref="DnsServerPolicy"/> comes from. Abstracted so the request path can be tested
    /// without a running web console.
    /// </summary>
    interface IDnsServerPolicySource : IDisposable
    {
        Task<DnsServerPolicy> FetchAsync(CancellationToken cancellationToken);
    }

    /// <summary>
    /// Reads the policy through the DNS server's documented HTTP API, authenticated with an API token:
    /// <c>api/allowed/export</c> (Allowed: View), <c>api/blocked/export</c> (Blocked: View) and
    /// <c>api/settings/get</c> (Settings: View).
    /// </summary>
    sealed class DnsServerWebApiPolicySource : IDnsServerPolicySource
    {
        #region variables

        readonly DnsServerPolicySyncConfig _config;
        readonly HttpClient _http;

        #endregion

        #region constructor

        public DnsServerWebApiPolicySource(DnsServerPolicySyncConfig config)
        {
            _config = config;

            SocketsHttpHandler handler = new SocketsHttpHandler();

            //the web console is local; a system proxy must never sit between the app and it
            handler.UseProxy = false;
            handler.ConnectTimeout = TimeSpan.FromSeconds(10);

            if (config.IgnoreCertificateErrors)
                handler.SslOptions.RemoteCertificateValidationCallback = delegate { return true; };

            _http = new HttpClient(handler);
            _http.Timeout = TimeSpan.FromSeconds(60);
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", config.ApiToken);
            _http.DefaultRequestHeaders.UserAgent.TryParseAdd("CNAMEBlockListApp");
        }

        #endregion

        #region private

        private async Task<string> GetAsync(string path, bool expectZoneList, CancellationToken cancellationToken)
        {
            using HttpResponseMessage response = await _http.GetAsync(new Uri(_config.WebServiceUrl, path), cancellationToken);

            string body = await response.Content.ReadAsStringAsync(cancellationToken);

            if (!response.IsSuccessStatusCode)
                throw new DnsServerPolicyException(path + " returned HTTP " + (int)response.StatusCode + " " + response.ReasonPhrase);

            if (expectZoneList)
            {
                //on an auth failure the export endpoints answer HTTP 200 with a JSON error body instead
                //of the text/plain zone list, so the content type is what tells the two apart
                string? mediaType = response.Content.Headers.ContentType?.MediaType;

                if (!string.Equals(mediaType, "text/plain", StringComparison.OrdinalIgnoreCase))
                    throw new DnsServerPolicyException(path + " did not return a zone list: " + DescribeError(body));
            }

            return body;
        }

        #endregion

        #region static

        internal static string DescribeError(string body)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement root = document.RootElement;

                string? message = root.GetPropertyValue("errorMessage", (string?)null);
                string? status = root.GetPropertyValue("status", (string?)null);

                if (!string.IsNullOrEmpty(message))
                    return message + (string.IsNullOrEmpty(status) ? "" : " (" + status + ")");

                if (!string.IsNullOrEmpty(status))
                    return status;
            }
            catch (JsonException)
            { }

            return body.Length > 200 ? body.Substring(0, 200) : body;
        }

        /// <summary>
        /// Parses the body of <c>api/allowed/export</c> or <c>api/blocked/export</c>: one zone name per
        /// line.
        /// </summary>
        internal static HashSet<string> ParseZoneExport(string text)
        {
            HashSet<string> zones = new HashSet<string>(StringComparer.Ordinal);

            using StringReader reader = new StringReader(text);
            string? line;

            while ((line = reader.ReadLine()) is not null)
            {
                line = line.Trim();

                if ((line.Length == 0) || line.StartsWith('#'))
                    continue;

                string? zone = App.NormalizeListDomain(line);
                if (zone is not null)
                    zones.Add(zone);
            }

            return zones;
        }

        /// <summary>
        /// Reads <c>response.blockingBypassList</c> from the body of <c>api/settings/get</c>.
        /// </summary>
        internal static NetworkAddress[] ParseBypassList(string settingsJson)
        {
            using JsonDocument document = JsonDocument.Parse(settingsJson);
            JsonElement root = document.RootElement;

            string? status = root.GetPropertyValue("status", (string?)null);

            if (!string.Equals(status, "ok", StringComparison.Ordinal))
                throw new DnsServerPolicyException("api/settings/get failed: " + DescribeError(settingsJson));

            List<NetworkAddress> networks = new List<NetworkAddress>();

            if (root.TryGetProperty("response", out JsonElement response) && response.TryGetProperty("blockingBypassList", out JsonElement jsonList) && (jsonList.ValueKind == JsonValueKind.Array))
            {
                foreach (JsonElement jsonEntry in jsonList.EnumerateArray())
                {
                    string? entry = jsonEntry.GetString();

                    if (!string.IsNullOrWhiteSpace(entry) && NetworkAddress.TryParse(entry.Trim(), out NetworkAddress network))
                        networks.Add(network);
                }
            }

            return networks.ToArray();
        }

        #endregion

        #region public

        public async Task<DnsServerPolicy> FetchAsync(CancellationToken cancellationToken)
        {
            HashSet<string> allowedZones = _config.SyncAllowedZones ? ParseZoneExport(await GetAsync("api/allowed/export", true, cancellationToken)) : new HashSet<string>(StringComparer.Ordinal);
            HashSet<string> blockedZones = _config.SyncBlockedZones ? ParseZoneExport(await GetAsync("api/blocked/export", true, cancellationToken)) : new HashSet<string>(StringComparer.Ordinal);
            NetworkAddress[] bypassNetworks = _config.SyncBlockingBypassList ? ParseBypassList(await GetAsync("api/settings/get", false, cancellationToken)) : [];

            return new DnsServerPolicy(allowedZones, blockedZones, bypassNetworks, DateTime.UtcNow);
        }

        public void Dispose()
        {
            _http.Dispose();
        }

        #endregion
    }

    /// <summary>
    /// Keeps a <see cref="DnsServerPolicy"/> current in the background and serves it lock free to the
    /// request path.
    /// </summary>
    /// <remarks>
    /// The last good policy is cached on disk, so after a restart the bypass and allowed lists apply
    /// immediately, even before the web console answers the first sync, and a failing sync never
    /// empties them.
    /// </remarks>
    sealed class DnsServerPolicySync : IDisposable
    {
        #region variables

        const string CACHE_FILE_NAME = "dns-server-policy.json";

        readonly IDnsServer _dnsServer;
        readonly IDnsServerPolicySource _source;
        readonly TimeSpan _interval;
        readonly string _cacheFilePath;
        readonly CancellationTokenSource _cancellation = new CancellationTokenSource();

        Timer? _timer;
        Task _initialSyncTask = Task.CompletedTask;

        volatile DnsServerPolicy _policy = DnsServerPolicy.Empty;
        volatile string? _lastError;
        string? _lastLoggedSummary;
        int _syncing;

        #endregion

        #region constructor

        public DnsServerPolicySync(IDnsServer dnsServer, IDnsServerPolicySource source, TimeSpan interval)
        {
            _dnsServer = dnsServer;
            _source = source;
            _interval = interval;
            _cacheFilePath = Path.Combine(dnsServer.ApplicationFolder, CACHE_FILE_NAME);
        }

        #endregion

        #region private

        private async void TimerCallbackAsync(object? state)
        {
            try
            {
                await SyncAsync();
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(ex);
            }
        }

        private static string Summarize(DnsServerPolicy policy)
        {
            return policy.AllowedZones.Count + " allowed zones, " + policy.BlockedZones.Count + " blocked zones, " + policy.BypassNetworks.Count + " bypass networks";
        }

        private void LoadCache()
        {
            try
            {
                if (!File.Exists(_cacheFilePath))
                    return;

                using FileStream fS = new FileStream(_cacheFilePath, FileMode.Open, FileAccess.Read);
                using JsonDocument document = JsonDocument.Parse(fS);
                JsonElement root = document.RootElement;

                HashSet<string> allowedZones = App.ReadDomainSet(root, "allowedZones");
                HashSet<string> blockedZones = App.ReadDomainSet(root, "blockedZones");
                List<NetworkAddress> bypassNetworks = new List<NetworkAddress>();

                if (root.TryGetProperty("blockingBypassList", out JsonElement jsonList) && (jsonList.ValueKind == JsonValueKind.Array))
                {
                    foreach (JsonElement jsonEntry in jsonList.EnumerateArray())
                    {
                        if (NetworkAddress.TryParse(jsonEntry.GetString(), out NetworkAddress network))
                            bypassNetworks.Add(network);
                    }
                }

                DateTime syncedOn = root.TryGetProperty("syncedOn", out JsonElement jsonSyncedOn) && jsonSyncedOn.TryGetDateTime(out DateTime value) ? value.ToUniversalTime() : DateTime.MinValue;

                _policy = new DnsServerPolicy(allowedZones, blockedZones, bypassNetworks.ToArray(), syncedOn);
                _lastLoggedSummary = Summarize(_policy);

                _dnsServer.WriteLog(App.APP_NAME + " app loaded the cached DNS server policy (" + _lastLoggedSummary + ") synced on " + (syncedOn == DateTime.MinValue ? "unknown" : syncedOn.ToString("u")));
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app could not read the cached DNS server policy; waiting for the first sync.", ex);
            }
        }

        private void SaveCache(DnsServerPolicy policy)
        {
            string tempFilePath = _cacheFilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";

            try
            {
                using (FileStream fS = new FileStream(tempFilePath, FileMode.Create, FileAccess.Write))
                {
                    using Utf8JsonWriter writer = new Utf8JsonWriter(fS, new JsonWriterOptions() { Indented = true });

                    writer.WriteStartObject();
                    writer.WriteString("syncedOn", policy.SyncedOn);

                    writer.WriteStartArray("allowedZones");
                    foreach (string zone in policy.AllowedZones)
                        writer.WriteStringValue(zone);
                    writer.WriteEndArray();

                    writer.WriteStartArray("blockedZones");
                    foreach (string zone in policy.BlockedZones)
                        writer.WriteStringValue(zone);
                    writer.WriteEndArray();

                    writer.WriteStartArray("blockingBypassList");
                    foreach (NetworkAddress network in policy.BypassNetworks)
                        writer.WriteStringValue(network.ToString());
                    writer.WriteEndArray();

                    writer.WriteEndObject();
                }

                File.Move(tempFilePath, _cacheFilePath, true);
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app could not write the DNS server policy cache.", ex);

                try
                {
                    File.Delete(tempFilePath);
                }
                catch
                { }
            }
        }

        #endregion

        #region public

        /// <summary>
        /// Loads the cached policy, then syncs immediately and every interval after that.
        /// </summary>
        public void Start()
        {
            LoadCache();

            _initialSyncTask = SyncAsync();

            _timer = new Timer(TimerCallbackAsync, null, _interval, _interval);
        }

        /// <summary>
        /// Fetches the policy once. Returns <c>true</c> when a new policy was applied. On failure the
        /// previous policy stays in force.
        /// </summary>
        public async Task<bool> SyncAsync()
        {
            if (Interlocked.Exchange(ref _syncing, 1) == 1)
                return false;

            try
            {
                DnsServerPolicy policy = await _source.FetchAsync(_cancellation.Token);

                if (_cancellation.IsCancellationRequested)
                    return false;

                bool recovered = _lastError is not null;

                _policy = policy;
                _lastError = null;

                SaveCache(policy);

                string summary = Summarize(policy);

                //log only on change or recovery; a sync every minute must not flood the log
                if (recovered || (summary != _lastLoggedSummary))
                {
                    _dnsServer.WriteLog(App.APP_NAME + " app synced the DNS server policy: " + summary);
                    _lastLoggedSummary = summary;
                }

                return true;
            }
            catch (OperationCanceledException) when (_cancellation.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception ex)
            {
                bool firstFailure = _lastError is null;

                _lastError = ex.Message;

                if (firstFailure)
                    _dnsServer.WriteLog(App.APP_NAME + " app failed to sync the DNS server Allowed / Blocked zones and Blocking Bypass List; the last known policy stays in force (" + Summarize(_policy) + ").", ex);

                return false;
            }
            finally
            {
                Interlocked.Exchange(ref _syncing, 0);
            }
        }

        public void Dispose()
        {
            _cancellation.Cancel();
            _timer?.Dispose();
            _source.Dispose();
        }

        #endregion

        #region properties

        public DnsServerPolicy Policy
        { get { return _policy; } }

        internal Task InitialSyncTask
        { get { return _initialSyncTask; } }

        public string Status
        {
            get
            {
                DnsServerPolicy policy = _policy;

                string status = policy.SyncedOn == DateTime.MinValue ? "not synced yet" : "synced " + policy.SyncedOn.ToString("u") + " (" + Summarize(policy) + ")";

                string? lastError = _lastError;
                if (lastError is not null)
                    status += "; last sync failed: " + lastError;

                return status;
            }
        }

        #endregion
    }
}
