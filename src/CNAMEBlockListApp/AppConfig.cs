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
using System.Net;
using System.Text.Json;
using TechnitiumLibrary;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace CNAMEBlockList
{
    /// <summary>
    /// An immutable snapshot of the app configuration. A new instance is built on every
    /// <c>InitializeAsync()</c> call and published to the request path with a single reference
    /// assignment, so a concurrent DNS request always sees either the whole old config or the whole
    /// new one and never a partially applied mixture.
    /// </summary>
    sealed class AppConfig
    {
        #region variables

        internal const string DEFAULT_GROUP_NAME = "default";

        /// <summary>
        /// Apps that do not implement <c>IDnsApplicationPreference</c> are treated as 100 by the DNS
        /// server, so a lower value puts this app ahead of them in the blocking handler order.
        /// </summary>
        internal const byte DEFAULT_APP_PREFERENCE = 10;

        readonly byte _appPreference;
        readonly bool _enableBlocking;
        readonly uint _blockingAnswerTtl;
        readonly CNameTarget _cnameTarget;
        readonly bool _protectBlockingCNameTarget;
        readonly bool _allowExtendedDnsError;
        readonly bool _setRecursionAvailable;
        readonly bool _resolveBlockingCName;
        readonly int _blockingCNameResolveIntervalMinutes;
        readonly bool _logBlockedQueries;

        readonly int _blockListUrlUpdateIntervalHours;
        readonly int _blockListUrlUpdateIntervalMinutes;
        readonly int _blockListUrlRetryIntervalMinutes;

        readonly Dictionary<EndPoint, string> _localEndPointGroupMap;
        readonly Dictionary<NetworkAddress, string> _networkGroupMap;
        readonly Dictionary<string, Group> _groups;

        //every distinct blocking CNAME target in use, for loop protection
        readonly HashSet<string> _cnameTargets;

        readonly DnsSOARecordData _soaRecord;
        readonly DnsNSRecordData _nsRecord;

        #endregion

        #region constructor

        public AppConfig(IDnsServer dnsServer, JsonElement jsonConfig)
        {
            int appPreference = jsonConfig.GetPropertyValue("appPreference", (int)DEFAULT_APP_PREFERENCE);

            if ((appPreference < 0) || (appPreference > 255))
                throw new InvalidOperationException("The 'appPreference' config property must be between 0 and 255.");

            _appPreference = (byte)appPreference;

            _enableBlocking = jsonConfig.GetPropertyValue("enableBlocking", true);
            _blockingAnswerTtl = jsonConfig.GetPropertyValue("blockingAnswerTtl", 30u);
            _protectBlockingCNameTarget = jsonConfig.GetPropertyValue("protectBlockingCNAMETarget", true);
            _allowExtendedDnsError = jsonConfig.GetPropertyValue("allowExtendedDnsError", true);

            //The DNS server does not pass isRecursionAllowed to a blocking app, and a blocked response
            //can be produced on the conditional forwarder path where recursion was never checked, so
            //the app cannot always derive the correct value. Default false matches what the DNS
            //server's own built-in blocking and the official Advanced Blocking app emit.
            _setRecursionAvailable = jsonConfig.GetPropertyValue("setRecursionAvailable", false);

            //Resolve the blocking CNAME target and return its address in the same answer, the way an
            //AdGuard Home DNS rewrite to a hostname does, so the client never needs a second lookup.
            _resolveBlockingCName = jsonConfig.GetPropertyValue("resolveBlockingCNAME", true);
            _blockingCNameResolveIntervalMinutes = jsonConfig.GetPropertyValue("blockingCNAMEResolveIntervalMinutes", 5);

            if (_blockingCNameResolveIntervalMinutes < 1)
                throw new InvalidOperationException("The 'blockingCNAMEResolveIntervalMinutes' config property must be at least 1.");
            _logBlockedQueries = jsonConfig.GetPropertyValue("logBlockedQueries", false);

            _blockListUrlUpdateIntervalHours = jsonConfig.GetPropertyValue("blockListUrlUpdateIntervalHours", 24);
            _blockListUrlUpdateIntervalMinutes = jsonConfig.GetPropertyValue("blockListUrlUpdateIntervalMinutes", 0);

            if ((_blockListUrlUpdateIntervalHours < 0) || (_blockListUrlUpdateIntervalMinutes < 0) || ((_blockListUrlUpdateIntervalHours == 0) && (_blockListUrlUpdateIntervalMinutes == 0)))
                throw new InvalidOperationException("The block list update interval must be greater than zero.");

            _blockListUrlRetryIntervalMinutes = jsonConfig.GetPropertyValue("blockListUrlRetryIntervalMinutes", 15);

            if (_blockListUrlRetryIntervalMinutes < 1)
                throw new InvalidOperationException("The 'blockListUrlRetryIntervalMinutes' config property must be at least 1.");

            //the CNAME that every blocked query is answered with, unless a group or a block list URL
            //entry overrides it
            _cnameTarget = CNameTarget.Parse(jsonConfig.GetPropertyValue("blockingCNAME", CNameTarget.DEFAULT_TARGET), "blockingCNAME");

            bool defaultEnableBlocking = jsonConfig.GetPropertyValue("enableBlocking", true);
            bool defaultAllowTxtBlockingReport = jsonConfig.GetPropertyValue("allowTxtBlockingReport", true);

            if (jsonConfig.TryReadObjectAsMap("localEndPointGroupMap",
                delegate (string localEP, JsonElement jsonGroup)
                {
                    if (!EndPointExtensions.TryParse(localEP, out EndPoint ep))
                        throw new InvalidOperationException("Local end point group map contains an invalid end point: " + localEP);

                    return new Tuple<EndPoint, string>(ep, jsonGroup.GetString() ?? "");
                },
                out Dictionary<EndPoint, string>? localEndPointGroupMap))
            {
                _localEndPointGroupMap = localEndPointGroupMap!;
            }
            else
            {
                _localEndPointGroupMap = [];
            }

            //groups: the official grouped schema is used when a "groups" array is present. When it is
            //absent the flat schema is used and is normalized into a single implicit group so that the
            //rest of the app has exactly one code path.
            Dictionary<string, Group> groups = new Dictionary<string, Group>(StringComparer.Ordinal);

            if (jsonConfig.TryGetProperty("groups", out JsonElement jsonGroups) && (jsonGroups.ValueKind == JsonValueKind.Array) && (jsonGroups.GetArrayLength() > 0))
            {
                foreach (JsonElement jsonGroup in jsonGroups.EnumerateArray())
                {
                    Group group = new Group(jsonGroup, null, _cnameTarget, defaultEnableBlocking, defaultAllowTxtBlockingReport);

                    if (groups.ContainsKey(group.Name))
                        throw new InvalidOperationException("Duplicate group name in config: " + group.Name);

                    groups.Add(group.Name, group);
                }
            }
            else
            {
                Group group = new Group(jsonConfig, DEFAULT_GROUP_NAME, _cnameTarget, defaultEnableBlocking, defaultAllowTxtBlockingReport);
                groups.Add(group.Name, group);
            }

            _groups = groups;

            if (jsonConfig.TryReadObjectAsMap("networkGroupMap",
                delegate (string network, JsonElement jsonGroup)
                {
                    if (!NetworkAddress.TryParse(network, out NetworkAddress networkAddress))
                        throw new InvalidOperationException("Network group map contains an invalid network address: " + network);

                    return new Tuple<NetworkAddress, string>(networkAddress, jsonGroup.GetString() ?? "");
                },
                out Dictionary<NetworkAddress, string>? networkGroupMap) && (networkGroupMap!.Count > 0))
            {
                _networkGroupMap = networkGroupMap;
            }
            else if (_groups.Count == 1)
            {
                //no explicit client mapping and a single group: apply it to every client
                string onlyGroup = string.Empty;

                foreach (KeyValuePair<string, Group> group in _groups)
                    onlyGroup = group.Key;

                _networkGroupMap = new Dictionary<NetworkAddress, string>(2)
                {
                    { NetworkAddress.Parse("0.0.0.0/0"), onlyGroup },
                    { NetworkAddress.Parse("::/0"), onlyGroup }
                };
            }
            else
            {
                _networkGroupMap = [];
            }

            //collect every blocking CNAME target actually in use so that none of them can be blocked
            _cnameTargets = new HashSet<string>(StringComparer.Ordinal) { _cnameTarget.Name };

            foreach (KeyValuePair<string, Group> group in _groups)
            {
                _cnameTargets.Add(group.Value.CNameTarget.Name);

                foreach (UrlEntry urlEntry in group.Value.BlockListUrls)
                    _cnameTargets.Add(urlEntry.CNameTarget.Name);

                foreach (UrlEntry urlEntry in group.Value.RegexBlockListUrls)
                    _cnameTargets.Add(urlEntry.CNameTarget.Name);

                foreach (UrlEntry urlEntry in group.Value.AdblockListUrls)
                    _cnameTargets.Add(urlEntry.CNameTarget.Name);
            }

            _soaRecord = new DnsSOARecordData(dnsServer.ServerDomain, dnsServer.ResponsiblePerson.Address, 1, 14400, 3600, 604800, _blockingAnswerTtl);
            _nsRecord = new DnsNSRecordData(dnsServer.ServerDomain);

            _policySyncConfig = DnsServerPolicySyncConfig.Parse(jsonConfig);
        }

        #endregion

        #region public

        /// <summary>
        /// Returns <c>true</c> when the domain is, or is a subdomain of, any configured blocking CNAME
        /// target.
        /// </summary>
        public bool IsBlockingCNameTarget(string domain)
        {
            return App.IsZoneFound(_cnameTargets, domain, out _);
        }

        #endregion

        #region properties

        public byte AppPreference
        { get { return _appPreference; } }

        public bool EnableBlocking
        { get { return _enableBlocking; } }

        public uint BlockingAnswerTtl
        { get { return _blockingAnswerTtl; } }

        public CNameTarget CNameTarget
        { get { return _cnameTarget; } }

        public bool ProtectBlockingCNameTarget
        { get { return _protectBlockingCNameTarget; } }

        public bool AllowExtendedDnsError
        { get { return _allowExtendedDnsError; } }

        public bool SetRecursionAvailable
        { get { return _setRecursionAvailable; } }

        public bool ResolveBlockingCName
        { get { return _resolveBlockingCName; } }

        public TimeSpan BlockingCNameResolveInterval
        { get { return TimeSpan.FromMinutes(_blockingCNameResolveIntervalMinutes); } }

        /// <summary>
        /// Every distinct blocking CNAME target in use across the global setting, the groups and the
        /// per URL overrides.
        /// </summary>
        public HashSet<string> CNameTargets
        { get { return _cnameTargets; } }

        public bool LogBlockedQueries
        { get { return _logBlockedQueries; } }

        /// <summary>
        /// How often the block list URLs are checked for a new version.
        /// </summary>
        public TimeSpan BlockListUrlUpdateInterval
        { get { return TimeSpan.FromHours(_blockListUrlUpdateIntervalHours).Add(TimeSpan.FromMinutes(_blockListUrlUpdateIntervalMinutes)); } }

        /// <summary>
        /// How soon a check is retried after a download failure, so a failing origin is not hit on
        /// every 60 second timer tick.
        /// </summary>
        public TimeSpan BlockListUrlRetryInterval
        { get { return TimeSpan.FromMinutes(_blockListUrlRetryIntervalMinutes); } }

        public int BlockListUrlUpdateIntervalHours
        { get { return _blockListUrlUpdateIntervalHours; } }

        public int BlockListUrlUpdateIntervalMinutes
        { get { return _blockListUrlUpdateIntervalMinutes; } }

        public Dictionary<EndPoint, string> LocalEndPointGroupMap
        { get { return _localEndPointGroupMap; } }

        public Dictionary<NetworkAddress, string> NetworkGroupMap
        { get { return _networkGroupMap; } }

        public Dictionary<string, Group> Groups
        { get { return _groups; } }

        public DnsSOARecordData SoaRecord
        { get { return _soaRecord; } }

        readonly DnsServerPolicySyncConfig? _policySyncConfig;

        /// <summary>
        /// Settings for enforcing the DNS server's Allowed zones, Blocked zones and Blocking Bypass
        /// List, or <c>null</c> when disabled.
        /// </summary>
        public DnsServerPolicySyncConfig? PolicySyncConfig
        { get { return _policySyncConfig; } }

        public DnsNSRecordData NsRecord
        { get { return _nsRecord; } }

        #endregion
    }
}
