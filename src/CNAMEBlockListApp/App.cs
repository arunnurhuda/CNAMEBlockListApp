/*
CNAMEBlockListApp - a Technitium DNS Server application
Copyright (C) 2026

Derived from the Technitium DNS Server "Advanced Blocking" app
(Copyright (C) 2026 Shreyas Zare (shreyas@technitium.com)) which is licensed
under the GNU General Public License v3 or later.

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
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace CNAMEBlockList
{
    /// <summary>
    /// Blocks domain names using block lists, using the same matching rules as the official Advanced
    /// Blocking app, but answers a blocked query with a CNAME record pointing at a configurable
    /// hostname instead of NXDOMAIN / NODATA / 0.0.0.0.
    /// </summary>
    public sealed class App : IDnsApplication, IDnsRequestBlockingHandler, IDnsApplicationPreference
    {
        #region variables

        internal const string APP_NAME = "CNAME Block List";

        readonly static JsonDocumentOptions _jsonParseOptions = new JsonDocumentOptions() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

        IDnsServer? _dnsServer;

        //the entire running configuration lives in a single immutable object that is swapped
        //atomically on reload, so a DNS request never observes a half applied config
        volatile AppConfig? _config;

        //list zone objects are keyed by URL and reused across reloads so that a config change does
        //not force a re-download of every block list
        Dictionary<Uri, BlockList> _allAllowListZones = [];
        Dictionary<Uri, BlockList> _allBlockListZones = [];
        Dictionary<Uri, RegexList> _allRegexAllowListZones = [];
        Dictionary<Uri, RegexList> _allRegexBlockListZones = [];
        Dictionary<Uri, AdBlockList> _allAdBlockListZones = [];

        //resolved addresses of every blocking CNAME target, keyed by target name and reused across
        //config reloads so a reload does not lose the already resolved block page addresses
        Dictionary<string, CNameTargetResolver> _cnameTargetResolvers = [];

        //the DNS server's own Allowed zones, Blocked zones and Blocking Bypass List, enforced by this
        //app because the DNS server stops enforcing them once its built-in blocking is disabled
        volatile DnsServerPolicySync? _policySync;

        /// <summary>
        /// Creates the policy source for a config; replaced by tests to avoid a live web console.
        /// </summary>
        internal Func<DnsServerPolicySyncConfig, IDnsServerPolicySource> PolicySourceFactory { get; set; } = static config => new DnsServerWebApiPolicySource(config);

        internal DnsServerPolicySync? PolicySync
        { get { return _policySync; } }

        Timer? _blockListUrlUpdateTimer;
        DateTime _blockListUrlLastUpdatedOn;
        DateTime _nextBlockListCheckOn = DateTime.MinValue;
        const int BLOCK_LIST_UPDATE_TIMER_INTERVAL = 60000;

        volatile string _status = "not initialized";

        //the background list load/refresh started by the last InitializeAsync() call; exposed so tests
        //can await it deterministically
        volatile Task _listLoadTask = Task.CompletedTask;

        #endregion

        #region IDisposable

        public void Dispose()
        {
            if (_blockListUrlUpdateTimer is not null)
            {
                _blockListUrlUpdateTimer.Dispose();
                _blockListUrlUpdateTimer = null;
            }

            DnsServerPolicySync? policySync = _policySync;
            _policySync = null;
            policySync?.Dispose();
        }

        #endregion

        #region private

        private async void BlockListUrlUpdateTimerCallbackAsync(object? state)
        {
            try
            {
                AppConfig? config = _config;
                if (config is null)
                    return;

                if (DateTime.UtcNow >= _nextBlockListCheckOn)
                {
                    (bool downloaded, bool failed) = await UpdateAllListsAsync();

                    if (downloaded)
                    {
                        //content actually changed; this is what "last update" means
                        _blockListUrlLastUpdatedOn = DateTime.UtcNow;
                    }

                    //A check that returned "not modified" is still a successful check and must reset
                    //the interval, otherwise the 60 second timer would re-check every minute forever.
                    //Only a genuine failure is retried early, and never faster than the retry interval.
                    _nextBlockListCheckOn = GetNextCheckTime(DateTime.UtcNow, failed, config.BlockListUrlUpdateInterval, config.BlockListUrlRetryInterval);

                    UpdateStatus();
                }

                //keep the block page addresses fresh; cheap, and skipped unless the interval elapsed
                if (config.ResolveBlockingCName)
                    await RefreshCNameTargetsAsync(config, false);
            }
            catch (Exception ex)
            {
                _dnsServer?.WriteLog(ex);
            }
        }

        private async Task RefreshCNameTargetsAsync(AppConfig config, bool force)
        {
            List<Task> tasks = new List<Task>(_cnameTargetResolvers.Count);

            foreach (KeyValuePair<string, CNameTargetResolver> resolver in _cnameTargetResolvers)
                tasks.Add(resolver.Value.RefreshAsync(config.BlockingAnswerTtl, config.BlockingCNameResolveInterval, force));

            await Task.WhenAll(tasks);
        }

        /// <summary>
        /// When the next block list check should run. A successful check that found no change resets
        /// this by the full interval; a failed check retries after the shorter retry interval.
        /// </summary>
        internal static DateTime GetNextCheckTime(DateTime now, bool failed, TimeSpan interval, TimeSpan retryInterval)
        {
            if (!failed)
                return now.Add(interval);

            //never retry slower than the normal interval, and never faster than the retry interval
            return now.Add(retryInterval < interval ? retryInterval : interval);
        }

        private async Task<(bool Downloaded, bool Failed)> UpdateAllListsAsync()
        {
            List<Task<ListUpdateResult>> updateTasks = new List<Task<ListUpdateResult>>();

            foreach (KeyValuePair<Uri, BlockList> zone in _allAllowListZones)
                updateTasks.Add(zone.Value.UpdateAsync());

            foreach (KeyValuePair<Uri, BlockList> zone in _allBlockListZones)
                updateTasks.Add(zone.Value.UpdateAsync());

            foreach (KeyValuePair<Uri, RegexList> zone in _allRegexAllowListZones)
                updateTasks.Add(zone.Value.UpdateAsync());

            foreach (KeyValuePair<Uri, RegexList> zone in _allRegexBlockListZones)
                updateTasks.Add(zone.Value.UpdateAsync());

            foreach (KeyValuePair<Uri, AdBlockList> zone in _allAdBlockListZones)
                updateTasks.Add(zone.Value.UpdateAsync());

            await Task.WhenAll(updateTasks);

            bool downloaded = false;
            bool failed = false;

            foreach (Task<ListUpdateResult> updateTask in updateTasks)
            {
                switch (await updateTask)
                {
                    case ListUpdateResult.Downloaded:
                        downloaded = true;
                        break;

                    case ListUpdateResult.Failed:
                        failed = true;
                        break;
                }
            }

            return (downloaded, failed);
        }

        private void UpdateStatus()
        {
            AppConfig? config = _config;
            if (config is null)
                return;

            int blockedCount = 0;
            int allowedCount = 0;

            foreach (KeyValuePair<Uri, BlockList> zone in _allBlockListZones)
                blockedCount += zone.Value.Count;

            foreach (KeyValuePair<Uri, AdBlockList> zone in _allAdBlockListZones)
                blockedCount += zone.Value.BlockedCount;

            foreach (KeyValuePair<Uri, BlockList> zone in _allAllowListZones)
                allowedCount += zone.Value.Count;

            foreach (KeyValuePair<string, Group> group in config.Groups)
            {
                blockedCount += group.Value.BlockedCount;
                allowedCount += group.Value.AllowedCount;
            }

            string resolvedTargets = "off";

            if (config.ResolveBlockingCName)
            {
                List<string> parts = new List<string>(_cnameTargetResolvers.Count);

                foreach (KeyValuePair<string, CNameTargetResolver> resolver in _cnameTargetResolvers)
                    parts.Add(resolver.Key + " -> " + resolver.Value.ARecordCount + " A / " + resolver.Value.AaaaRecordCount + " AAAA");

                resolvedTargets = parts.Count > 0 ? string.Join(", ", parts) : "none";
            }

            _status = "blocking is " + (config.EnableBlocking ? "enabled" : "disabled") +
                "; blocking CNAME: " + config.CNameTarget.PresentationName +
                "; resolved block page addresses: " + resolvedTargets +
                "; blocking answer TTL: " + config.BlockingAnswerTtl +
                "; groups: " + config.Groups.Count +
                "; block lists: " + (_allBlockListZones.Count + _allAdBlockListZones.Count + _allRegexBlockListZones.Count) +
                "; blocked domains loaded: " + blockedCount.ToString("N0") +
                "; allowed domains loaded: " + allowedCount.ToString("N0") +
                "; last block list update: " + (_blockListUrlLastUpdatedOn == DateTime.MinValue ? "never" : _blockListUrlLastUpdatedOn.ToString("u")) +
                "; next block list check: " + (_nextBlockListCheckOn == DateTime.MinValue ? "pending" : _nextBlockListCheckOn.ToString("u"));
        }

        internal static string? GetParentZone(string domain)
        {
            int i = domain.IndexOf('.');
            if (i > -1)
                return domain.Substring(i + 1);

            //dont return root zone
            return null;
        }

        /// <summary>
        /// Parent domain matching: "foo.bar.example.com" matches an entry for "example.com".
        /// </summary>
        internal static bool IsZoneFound(HashSet<string> domains, string? domain, out string? foundZone)
        {
            if (domains.Count > 0)
            {
                while (domain is not null)
                {
                    if (domains.Contains(domain))
                    {
                        foundZone = domain;
                        return true;
                    }

                    domain = GetParentZone(domain);
                }
            }

            foundZone = null;
            return false;
        }

        internal static bool IsZoneFound(Dictionary<Uri, BlockList> listZones, string domain)
        {
            foreach (KeyValuePair<Uri, BlockList> listZone in listZones)
            {
                if (listZone.Value.IsZoneFound(domain, out _))
                    return true;
            }

            return false;
        }

        internal static bool IsZoneFound(Dictionary<Uri, ListZoneEntry<BlockList>> listZones, string domain, out string? foundZone, out UrlEntry? listUrl)
        {
            foreach (KeyValuePair<Uri, ListZoneEntry<BlockList>> listZone in listZones)
            {
                if (listZone.Value.List.IsZoneFound(domain, out foundZone))
                {
                    listUrl = listZone.Value.UrlEntry;
                    return true;
                }
            }

            foundZone = null;
            listUrl = null;
            return false;
        }

        internal static bool IsZoneAllowed(Dictionary<Uri, ListZoneEntry<AdBlockList>> listZones, string domain)
        {
            foreach (KeyValuePair<Uri, ListZoneEntry<AdBlockList>> listZone in listZones)
            {
                if (listZone.Value.List.IsZoneAllowed(domain, out _))
                    return true;
            }

            return false;
        }

        internal static bool IsZoneBlocked(Dictionary<Uri, ListZoneEntry<AdBlockList>> listZones, string domain, out string? foundZone, out UrlEntry? listUrl)
        {
            foreach (KeyValuePair<Uri, ListZoneEntry<AdBlockList>> listZone in listZones)
            {
                if (listZone.Value.List.IsZoneBlocked(domain, out foundZone))
                {
                    listUrl = listZone.Value.UrlEntry;
                    return true;
                }
            }

            foundZone = null;
            listUrl = null;
            return false;
        }

        internal static bool IsMatchFound(IReadOnlyList<System.Text.RegularExpressions.Regex> regices, string domain, out string? matchingPattern)
        {
            foreach (System.Text.RegularExpressions.Regex regex in regices)
            {
                if (regex.IsMatch(domain))
                {
                    matchingPattern = regex.ToString();
                    return true;
                }
            }

            matchingPattern = null;
            return false;
        }

        internal static bool IsMatchFound(Dictionary<Uri, RegexList> regexListZones, string domain)
        {
            foreach (KeyValuePair<Uri, RegexList> regexListZone in regexListZones)
            {
                if (regexListZone.Value.IsMatchFound(domain, out _))
                    return true;
            }

            return false;
        }

        internal static bool IsMatchFound(Dictionary<Uri, ListZoneEntry<RegexList>> regexListZones, string domain, out string? matchingPattern, out UrlEntry? listUrl)
        {
            foreach (KeyValuePair<Uri, ListZoneEntry<RegexList>> regexListZone in regexListZones)
            {
                if (regexListZone.Value.List.IsMatchFound(domain, out matchingPattern))
                {
                    listUrl = regexListZone.Value.UrlEntry;
                    return true;
                }
            }

            matchingPattern = null;
            listUrl = null;
            return false;
        }

        /// <summary>
        /// Normalizes a domain name read from a block/allow list entry. Returns <c>null</c> when the
        /// entry is not a usable domain name.
        /// </summary>
        internal static string? NormalizeListDomain(string? domain)
        {
            if (domain is null)
                return null;

            //a leading "*." wildcard is redundant since matching is parent domain based; strip it
            //along with any leading/trailing dots and whitespace
            domain = domain.Trim(' ', '\t', '*', '.');

            if (domain.Length == 0)
                return null;

            if (DnsClient.IsDomainNameUnicode(domain))
            {
                try
                {
                    domain = DnsClient.ConvertDomainNameToAscii(domain);
                }
                catch
                {
                    return null;
                }
            }

            domain = domain.ToLowerInvariant();

            if (!DnsClient.IsDomainNameValid(domain))
                return null;

            if (IPAddress.TryParse(domain, out _))
                return null;

            return domain;
        }

        internal static HashSet<string> ReadDomainSet(JsonElement jsonElement, string propertyName)
        {
            HashSet<string> set = new HashSet<string>(StringComparer.Ordinal);

            if (jsonElement.TryGetProperty(propertyName, out JsonElement jsonArray) && (jsonArray.ValueKind == JsonValueKind.Array))
            {
                foreach (JsonElement jsonEntry in jsonArray.EnumerateArray())
                {
                    string? domain = NormalizeListDomain(jsonEntry.GetString());
                    if (domain is not null)
                        set.Add(domain);
                }
            }

            return set;
        }

        private static string? GetGroupName(AppConfig config, DnsDatagram request, IPEndPoint remoteEP)
        {
            if ((request.Metadata is not null) && (request.Metadata.NameServer is not null) && (config.LocalEndPointGroupMap.Count > 0))
            {
                Uri requestLocalUriEP = request.Metadata.NameServer.DoHEndPoint;
                if (requestLocalUriEP is not null)
                {
                    foreach (KeyValuePair<EndPoint, string> entry in config.LocalEndPointGroupMap)
                    {
                        if (entry.Key is DomainEndPoint ep)
                        {
                            if (((ep.Port == 0) || (ep.Port == requestLocalUriEP.Port)) && ep.Address.Equals(requestLocalUriEP.Host, StringComparison.OrdinalIgnoreCase))
                                return entry.Value;
                        }
                    }
                }

                DomainEndPoint requestLocalDomainEP = request.Metadata.NameServer.DomainEndPoint;
                if (requestLocalDomainEP is not null)
                {
                    foreach (KeyValuePair<EndPoint, string> entry in config.LocalEndPointGroupMap)
                    {
                        if (entry.Key is DomainEndPoint ep)
                        {
                            if (((ep.Port == 0) || (ep.Port == requestLocalDomainEP.Port)) && ep.Address.Equals(requestLocalDomainEP.Address, StringComparison.OrdinalIgnoreCase))
                                return entry.Value;
                        }
                    }
                }

                IPEndPoint requestLocalEP = request.Metadata.NameServer.IPEndPoint;
                if (requestLocalEP is not null)
                {
                    foreach (KeyValuePair<EndPoint, string> entry in config.LocalEndPointGroupMap)
                    {
                        if (entry.Key is IPEndPoint ep)
                        {
                            if (((ep.Port == 0) || (ep.Port == requestLocalEP.Port)) && ep.Address.Equals(requestLocalEP.Address))
                                return entry.Value;
                        }
                    }
                }
            }

            string? groupName = null;
            IPAddress remoteIP = remoteEP.Address;
            NetworkAddress? network = null;

            foreach (KeyValuePair<NetworkAddress, string> entry in config.NetworkGroupMap)
            {
                if (entry.Key.Contains(remoteIP) && ((network is null) || (entry.Key.PrefixLength > network.PrefixLength)))
                {
                    network = entry.Key;
                    groupName = entry.Value;
                }
            }

            return groupName;
        }

        /// <summary>
        /// Pre-resolved address records for a blocking CNAME target. Returns an empty array when the
        /// target has not resolved yet, so the caller falls back to a CNAME only answer.
        /// </summary>
        private DnsResourceRecord[] GetTargetRecords(string target, DnsResourceRecordType type)
        {
            if (_cnameTargetResolvers.TryGetValue(target, out CNameTargetResolver? resolver))
                return resolver.GetRecords(type);

            return [];
        }

        private static Group? GetGroup(AppConfig config, DnsDatagram request, IPEndPoint remoteEP)
        {
            string? groupName = GetGroupName(config, request, remoteEP);
            if (groupName is null)
                return null;

            if (!config.Groups.TryGetValue(groupName, out Group? group))
                return null;

            if (!group.EnableBlocking)
                return null;

            return group;
        }

        #endregion

        #region public

        public Task InitializeAsync(IDnsServer dnsServer, string? config)
        {
            _dnsServer = dnsServer;

            if (config is null)
                throw new InvalidOperationException("The " + APP_NAME + " app requires a dnsApp.config file.");

            Directory.CreateDirectory(Path.Combine(_dnsServer.ApplicationFolder, "blocklists"));

            using JsonDocument jsonDocument = JsonDocument.Parse(config, _jsonParseOptions);
            JsonElement jsonConfig = jsonDocument.RootElement;

            AppConfig appConfig = new AppConfig(dnsServer, jsonConfig);

            //register/reuse the list zone objects for every URL referenced by any group
            {
                Dictionary<Uri, BlockList> allAllowListZones = new Dictionary<Uri, BlockList>();
                Dictionary<Uri, BlockList> allBlockListZones = new Dictionary<Uri, BlockList>();
                Dictionary<Uri, RegexList> allRegexAllowListZones = new Dictionary<Uri, RegexList>();
                Dictionary<Uri, RegexList> allRegexBlockListZones = new Dictionary<Uri, RegexList>();
                Dictionary<Uri, AdBlockList> allAdBlockListZones = new Dictionary<Uri, AdBlockList>();

                foreach (KeyValuePair<string, Group> entry in appConfig.Groups)
                {
                    Group group = entry.Value;

                    foreach (Uri url in group.AllowListUrls)
                    {
                        if (!allAllowListZones.ContainsKey(url))
                            allAllowListZones.Add(url, _allAllowListZones.TryGetValue(url, out BlockList? existing) ? existing : new BlockList(dnsServer, url, true));
                    }

                    foreach (UrlEntry url in group.BlockListUrls)
                    {
                        if (!allBlockListZones.ContainsKey(url.Uri!))
                            allBlockListZones.Add(url.Uri!, _allBlockListZones.TryGetValue(url.Uri!, out BlockList? existing) ? existing : new BlockList(dnsServer, url.Uri!, false));
                    }

                    foreach (Uri url in group.RegexAllowListUrls)
                    {
                        if (!allRegexAllowListZones.ContainsKey(url))
                            allRegexAllowListZones.Add(url, _allRegexAllowListZones.TryGetValue(url, out RegexList? existing) ? existing : new RegexList(dnsServer, url, true));
                    }

                    foreach (UrlEntry url in group.RegexBlockListUrls)
                    {
                        if (!allRegexBlockListZones.ContainsKey(url.Uri!))
                            allRegexBlockListZones.Add(url.Uri!, _allRegexBlockListZones.TryGetValue(url.Uri!, out RegexList? existing) ? existing : new RegexList(dnsServer, url.Uri!, false));
                    }

                    foreach (UrlEntry url in group.AdblockListUrls)
                    {
                        if (!allAdBlockListZones.ContainsKey(url.Uri!))
                            allAdBlockListZones.Add(url.Uri!, _allAdBlockListZones.TryGetValue(url.Uri!, out AdBlockList? existing) ? existing : new AdBlockList(dnsServer, url.Uri!));
                    }
                }

                _allAllowListZones = allAllowListZones;
                _allBlockListZones = allBlockListZones;
                _allRegexAllowListZones = allRegexAllowListZones;
                _allRegexBlockListZones = allRegexBlockListZones;
                _allAdBlockListZones = allAdBlockListZones;
            }

            //reuse the resolver for a target that is still in use, so a config reload keeps the block
            //page addresses that are already resolved
            {
                Dictionary<string, CNameTargetResolver> resolvers = new Dictionary<string, CNameTargetResolver>(appConfig.CNameTargets.Count, StringComparer.Ordinal);

                foreach (string target in appConfig.CNameTargets)
                    resolvers.Add(target, _cnameTargetResolvers.TryGetValue(target, out CNameTargetResolver? existing) ? existing : new CNameTargetResolver(dnsServer, target));

                _cnameTargetResolvers = resolvers;
            }

            foreach (KeyValuePair<string, Group> group in appConfig.Groups)
                group.Value.LoadListZones(this);

            //publish the new config atomically; in flight requests keep using the previous snapshot
            _config = appConfig;

            //(re)start enforcing the DNS server's Allowed zones, Blocked zones and Blocking Bypass List.
            //The new instance loads the cached policy before it replaces the old one, so enforcement
            //never lapses during a config reload.
            {
                DnsServerPolicySync? newPolicySync = null;

                if (appConfig.PolicySyncConfig is not null)
                {
                    newPolicySync = new DnsServerPolicySync(dnsServer, PolicySourceFactory(appConfig.PolicySyncConfig), appConfig.PolicySyncConfig.SyncInterval);
                    newPolicySync.Start();
                }

                DnsServerPolicySync? oldPolicySync = _policySync;
                _policySync = newPolicySync;
                oldPolicySync?.Dispose();
            }

            dnsServer.WriteLog(APP_NAME + " app started. Blocking CNAME: " + appConfig.CNameTarget.PresentationName + "; blocking answer TTL: " + appConfig.BlockingAnswerTtl + "; groups: " + appConfig.Groups.Count);

            foreach (KeyValuePair<string, Group> group in appConfig.Groups)
                dnsServer.WriteLog(APP_NAME + " app loaded all zones successfully for group: " + group.Key + " (blocking CNAME: " + group.Value.CNameTarget.PresentationName + ")");

            UpdateStatus();

            //download/load the list files off the DNS request path
            _listLoadTask = Task.Run(async delegate ()
            {
                try
                {
                    //resolve the block page addresses first: it is quick and makes the very first
                    //blocked answer complete, rather than waiting behind a large block list download
                    if (appConfig.ResolveBlockingCName)
                        await RefreshCNameTargetsAsync(appConfig, true);

                    List<Task> loadTasks = new List<Task>();

                    foreach (KeyValuePair<Uri, BlockList> zone in _allAllowListZones)
                        loadTasks.Add(zone.Value.LoadAsync());

                    foreach (KeyValuePair<Uri, BlockList> zone in _allBlockListZones)
                        loadTasks.Add(zone.Value.LoadAsync());

                    foreach (KeyValuePair<Uri, RegexList> zone in _allRegexAllowListZones)
                        loadTasks.Add(zone.Value.LoadAsync());

                    foreach (KeyValuePair<Uri, RegexList> zone in _allRegexBlockListZones)
                        loadTasks.Add(zone.Value.LoadAsync());

                    foreach (KeyValuePair<Uri, AdBlockList> zone in _allAdBlockListZones)
                        loadTasks.Add(zone.Value.LoadAsync());

                    await Task.WhenAll(loadTasks);

                    if (_blockListUrlUpdateTimer is null)
                    {
                        DateTime latest = DateTime.MinValue;

                        void Track(DateTime lastModified)
                        {
                            if (lastModified > latest)
                                latest = lastModified;
                        }

                        foreach (KeyValuePair<Uri, BlockList> zone in _allAllowListZones)
                            Track(zone.Value.LastModified);

                        foreach (KeyValuePair<Uri, BlockList> zone in _allBlockListZones)
                            Track(zone.Value.LastModified);

                        foreach (KeyValuePair<Uri, RegexList> zone in _allRegexAllowListZones)
                            Track(zone.Value.LastModified);

                        foreach (KeyValuePair<Uri, RegexList> zone in _allRegexBlockListZones)
                            Track(zone.Value.LastModified);

                        foreach (KeyValuePair<Uri, AdBlockList> zone in _allAdBlockListZones)
                            Track(zone.Value.LastModified);

                        _blockListUrlLastUpdatedOn = latest;

                        //schedule the first check one full interval after the newest list file, so a
                        //restart does not re-check lists that were just refreshed
                        _nextBlockListCheckOn = latest == DateTime.MinValue ? DateTime.UtcNow : latest.Add(appConfig.BlockListUrlUpdateInterval);

                        _blockListUrlUpdateTimer = new Timer(BlockListUrlUpdateTimerCallbackAsync, null, Timeout.Infinite, Timeout.Infinite);
                        _blockListUrlUpdateTimer.Change(BLOCK_LIST_UPDATE_TIMER_INTERVAL, BLOCK_LIST_UPDATE_TIMER_INTERVAL);
                    }

                    UpdateStatus();
                    dnsServer.WriteLog(APP_NAME + " app: " + _status);
                }
                catch (Exception ex)
                {
                    _dnsServer?.WriteLog(ex);
                }
            });

            return Task.CompletedTask;
        }

        public Task<bool> IsAllowedAsync(DnsDatagram request, IPEndPoint remoteEP)
        {
            AppConfig? config = _config;

            if ((config is null) || !config.EnableBlocking || (request.Question.Count == 0))
                return Task.FromResult(false);

            string domain = request.Question[0].Name.ToLowerInvariant();

            //never let a blocking CNAME target get blocked: every blocked client follows the CNAME to
            //that hostname, so blocking it would break the block page and create a resolution loop
            if (config.ProtectBlockingCNameTarget && config.IsBlockingCNameTarget(domain))
                return Task.FromResult(true);

            //the DNS server's Blocking Bypass List and Allowed zones. Returning true here skips every
            //blocking handler, exactly like the DNS server's own checks would with blocking enabled.
            DnsServerPolicySync? policySync = _policySync;
            if (policySync is not null)
            {
                DnsServerPolicy policy = policySync.Policy;

                if (policy.IsBypassed(remoteEP.Address) || policy.IsAllowed(domain, out _))
                    return Task.FromResult(true);
            }

            Group? group = GetGroup(config, request, remoteEP);
            if (group is null)
                return Task.FromResult(false);

            return Task.FromResult(group.IsZoneAllowed(domain));
        }

        public Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP)
        {
            AppConfig? config = _config;

            if ((config is null) || !config.EnableBlocking || (request.Question.Count == 0))
                return Task.FromResult<DnsDatagram?>(null);

            Group? group = GetGroup(config, request, remoteEP);
            if (group is null)
                return Task.FromResult<DnsDatagram?>(null);

            DnsQuestionRecord question = request.Question[0];
            string domain = question.Name.ToLowerInvariant();

            string? blockedDomain;
            string? blockedRegex;
            UrlEntry? blockListUrl;
            bool fromServerBlockedZone = false;

            //the DNS server's Blocked zones, answered with this group's CNAME instead of the server's
            //own blocking type
            DnsServerPolicySync? policySync = _policySync;
            if ((policySync is not null) && policySync.Policy.IsBlocked(domain, out string? blockedZone))
            {
                blockedDomain = blockedZone;
                blockedRegex = null;
                blockListUrl = group.InlineEntry;
                fromServerBlockedZone = true;
            }
            else if (!group.IsZoneBlocked(domain, out blockedDomain, out blockedRegex, out blockListUrl))
            {
                return Task.FromResult<DnsDatagram?>(null);
            }

            CNameTarget target = blockListUrl!.CNameTarget;

            string GetBlockingReport()
            {
                StringBuilder sb = new StringBuilder(160);

                sb.Append("source=cname-block-list; group=").Append(group.Name);

                if (fromServerBlockedZone)
                    sb.Append("; list=dns-server-blocked-zone");

                if (blockedRegex is null)
                {
                    if (blockListUrl.Uri is not null)
                        sb.Append("; blockListUrl=").Append(blockListUrl.Uri.AbsoluteUri);

                    sb.Append("; domain=").Append(blockedDomain ?? domain);
                }
                else
                {
                    if (blockListUrl.Uri is not null)
                        sb.Append("; regexBlockListUrl=").Append(blockListUrl.Uri.AbsoluteUri);

                    sb.Append("; regex=").Append(blockedRegex);
                }

                sb.Append("; cname=").Append(target.PresentationName);

                return sb.ToString();
            }

            if (config.LogBlockedQueries)
                _dnsServer?.WriteLog(APP_NAME + " app blocked query: " + question.Name + " " + question.Type + " -> CNAME " + target.PresentationName + " [group=" + group.Name + "]");

            //TXT blocking report keeps the Advanced Blocking app diagnostic behaviour
            if (group.AllowTxtBlockingReport && (question.Type == DnsResourceRecordType.TXT))
            {
                DnsResourceRecord[] txtAnswer = [new DnsResourceRecord(question.Name, DnsResourceRecordType.TXT, question.Class, config.BlockingAnswerTtl, new DnsTXTRecordData(GetBlockingReport()))];

                return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, config.SetRecursionAvailable, false, false, DnsResponseCode.NoError, request.Question, txtAnswer));
            }

            EDnsOption[]? options = null;

            if (config.AllowExtendedDnsError && (request.EDNS is not null))
                options = [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Blocked, GetBlockingReport()))];

            IReadOnlyList<DnsResourceRecord>? answer = null;
            IReadOnlyList<DnsResourceRecord>? authority = null;

            switch (question.Type)
            {
                case DnsResourceRecordType.DS:
                    //DS lives on the parent side of a delegation. Answering a CNAME here would break
                    //DNSSEC delegation handling in downstream validators, so answer NODATA instead.
                    authority = [new DnsResourceRecord(blockedDomain ?? question.Name, DnsResourceRecordType.SOA, question.Class, config.BlockingAnswerTtl, config.SoaRecord)];
                    break;

                case DnsResourceRecordType.SOA:
                    //answer as the authority for the blocked zone, same as the Advanced Blocking app
                    answer = [new DnsResourceRecord(blockedDomain ?? question.Name, DnsResourceRecordType.SOA, question.Class, config.BlockingAnswerTtl, config.SoaRecord)];
                    break;

                case DnsResourceRecordType.NS:
                    {
                        string zone = blockedDomain ?? question.Name;

                        if (question.Name.Equals(zone, StringComparison.OrdinalIgnoreCase))
                            answer = [new DnsResourceRecord(zone, DnsResourceRecordType.NS, question.Class, config.BlockingAnswerTtl, config.NsRecord)];
                        else
                            authority = [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, question.Class, config.BlockingAnswerTtl, config.SoaRecord)];
                    }
                    break;

                default:
                    //A, AAAA, CNAME, HTTPS, SVCB and every other type get the blocking CNAME. A name
                    //that owns a CNAME cannot own any other type, so this is a consistent answer.
                    if (domain.Equals(target.Name, StringComparison.Ordinal))
                    {
                        //CNAME loop guard: never answer "<name> CNAME <name>"
                        authority = [new DnsResourceRecord(blockedDomain ?? question.Name, DnsResourceRecordType.SOA, question.Class, config.BlockingAnswerTtl, config.SoaRecord)];
                        break;
                    }

                    DnsResourceRecord cnameRecord = new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, config.BlockingAnswerTtl, target.RecordData);

                    //for address queries, follow the CNAME here and return the block page address in
                    //the same answer, so the client does not need a second lookup that could fail
                    if (config.ResolveBlockingCName && ((question.Type == DnsResourceRecordType.A) || (question.Type == DnsResourceRecordType.AAAA)))
                    {
                        DnsResourceRecord[] targetRecords = GetTargetRecords(target.Name, question.Type);

                        if (targetRecords.Length > 0)
                        {
                            DnsResourceRecord[] chain = new DnsResourceRecord[targetRecords.Length + 1];
                            chain[0] = cnameRecord;
                            Array.Copy(targetRecords, 0, chain, 1, targetRecords.Length);

                            answer = chain;
                            break;
                        }
                    }

                    answer = [cnameRecord];
                    break;
            }

            return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, config.SetRecursionAvailable, false, false, DnsResponseCode.NoError, request.Question, answer, authority, null, request.EDNS is null ? ushort.MinValue : _dnsServer!.UdpPayloadSize, EDnsHeaderFlags.None, options));
        }

        #endregion

        #region properties

        public string Description
        { get { return "Blocks domain names using block lists and answers blocked queries with a CNAME record pointing to a configurable hostname (default: " + CNameTarget.DEFAULT_TARGET + ") instead of NXDOMAIN, NODATA or 0.0.0.0.\n\nStatus: " + _status + "; dns server policy: " + (_policySync?.Status ?? "off"); } }

        /// <summary>
        /// The DNS server sorts blocking handlers by this value ascending and returns the first
        /// non-null response, treating an app that does not implement this interface as 100. A low
        /// default therefore keeps this app ahead of any other installed blocking app (for example
        /// the Advanced Blocking app configured with blockAsNxDomain), so a blocked name always gets
        /// the CNAME rather than another app's NXDOMAIN or NODATA.
        /// </summary>
        public byte Preference
        { get { return _config?.AppPreference ?? AppConfig.DEFAULT_APP_PREFERENCE; } }

        internal string Status
        { get { return _status; } }

        internal Task ListLoadTask
        { get { return _listLoadTask; } }

        internal Dictionary<Uri, BlockList> AllAllowListZones
        { get { return _allAllowListZones; } }

        internal Dictionary<Uri, BlockList> AllBlockListZones
        { get { return _allBlockListZones; } }

        internal Dictionary<Uri, RegexList> AllRegexAllowListZones
        { get { return _allRegexAllowListZones; } }

        internal Dictionary<Uri, RegexList> AllRegexBlockListZones
        { get { return _allRegexBlockListZones; } }

        internal Dictionary<Uri, AdBlockList> AllAdBlockListZones
        { get { return _allAdBlockListZones; } }

        #endregion
    }
}
