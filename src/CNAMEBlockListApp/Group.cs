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

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.RegularExpressions;
using TechnitiumLibrary;

namespace CNAMEBlockList
{
    /// <summary>
    /// A set of block/allow lists applied to one class of clients. When the config uses the flat
    /// schema a single implicit group named "default" is built from the root object.
    /// </summary>
    sealed class Group
    {
        #region variables

        readonly string _name;
        readonly bool _enableBlocking;
        readonly bool _allowTxtBlockingReport;
        readonly CNameTarget _cnameTarget;

        readonly HashSet<string> _allowed;
        readonly HashSet<string> _blocked;
        readonly Uri[] _allowListUrls;
        readonly UrlEntry[] _blockListUrls;

        readonly Regex[] _allowedRegex;
        readonly Regex[] _blockedRegex;
        readonly Uri[] _regexAllowListUrls;
        readonly UrlEntry[] _regexBlockListUrls;

        readonly UrlEntry[] _adblockListUrls;

        //used to report matches that came from the inline "blocked"/"blockedRegex" config arrays
        readonly UrlEntry _inlineEntry;

        Dictionary<Uri, BlockList> _allowListZones = [];
        Dictionary<Uri, ListZoneEntry<BlockList>> _blockListZones = [];

        Dictionary<Uri, RegexList> _regexAllowListZones = [];
        Dictionary<Uri, ListZoneEntry<RegexList>> _regexBlockListZones = [];

        Dictionary<Uri, ListZoneEntry<AdBlockList>> _adBlockListZones = [];

        #endregion

        #region constructor

        /// <param name="jsonGroup">The group object, or the config root when using the flat schema.</param>
        /// <param name="nameOverride">Group name to use when the object has no "name" property.</param>
        /// <param name="defaultCNameTarget">The app wide blocking CNAME target.</param>
        public Group(JsonElement jsonGroup, string? nameOverride, CNameTarget defaultCNameTarget, bool defaultEnableBlocking, bool defaultAllowTxtBlockingReport)
        {
            if (nameOverride is not null)
            {
                _name = nameOverride;
            }
            else
            {
                string? name = jsonGroup.GetPropertyValue("name", (string?)null);

                if (string.IsNullOrWhiteSpace(name))
                    throw new InvalidOperationException("Every entry in the 'groups' array must have a non empty 'name' property.");

                _name = name;
            }

            _enableBlocking = jsonGroup.GetPropertyValue("enableBlocking", defaultEnableBlocking);
            _allowTxtBlockingReport = jsonGroup.GetPropertyValue("allowTxtBlockingReport", defaultAllowTxtBlockingReport);

            //a group may answer with its own blocking CNAME, e.g. a different block page per group
            string? groupCName = jsonGroup.GetPropertyValue("blockingCNAME", (string?)null);
            _cnameTarget = groupCName is null ? defaultCNameTarget : CNameTarget.Parse(groupCName, "groups[" + _name + "].blockingCNAME");

            _inlineEntry = new UrlEntry(null, _cnameTarget);

            _allowed = App.ReadDomainSet(jsonGroup, "allowed");
            _blocked = App.ReadDomainSet(jsonGroup, "blocked");

            //every list property is optional, so the flat schema only needs the ones actually in use
            _allowListUrls = jsonGroup.TryReadArray("allowListUrls", GetUriEntry, out Uri[]? allowListUrls) ? (allowListUrls ?? []) : [];
            _blockListUrls = jsonGroup.TryReadArray("blockListUrls", GetUrlEntry, out UrlEntry[]? blockListUrls) ? (blockListUrls ?? []) : [];

            _allowedRegex = jsonGroup.TryReadArray("allowedRegex", GetRegexEntry, out Regex[]? allowedRegex) ? (allowedRegex ?? []) : [];
            _blockedRegex = jsonGroup.TryReadArray("blockedRegex", GetRegexEntry, out Regex[]? blockedRegex) ? (blockedRegex ?? []) : [];
            _regexAllowListUrls = jsonGroup.TryReadArray("regexAllowListUrls", GetUriEntry, out Uri[]? regexAllowListUrls) ? (regexAllowListUrls ?? []) : [];
            _regexBlockListUrls = jsonGroup.TryReadArray("regexBlockListUrls", GetUrlEntry, out UrlEntry[]? regexBlockListUrls) ? (regexBlockListUrls ?? []) : [];

            _adblockListUrls = jsonGroup.TryReadArray("adblockListUrls", GetUrlEntry, out UrlEntry[]? adblockListUrls) ? (adblockListUrls ?? []) : [];
        }

        #endregion

        #region private

        private static Uri GetUriEntry(string uriString)
        {
            return new Uri(uriString);
        }

        private UrlEntry GetUrlEntry(JsonElement jsonUrl)
        {
            return new UrlEntry(jsonUrl, _cnameTarget);
        }

        private static Regex GetRegexEntry(string pattern)
        {
            return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
        }

        #endregion

        #region public

        /// <summary>
        /// Binds this group to the shared list zone objects owned by the app.
        /// </summary>
        public void LoadListZones(App app)
        {
            {
                Dictionary<Uri, BlockList> allowListZones = new Dictionary<Uri, BlockList>(_allowListUrls.Length);

                foreach (Uri listUrl in _allowListUrls)
                {
                    if (app.AllAllowListZones.TryGetValue(listUrl, out BlockList? zone))
                        allowListZones[listUrl] = zone;
                }

                _allowListZones = allowListZones;
            }

            {
                Dictionary<Uri, ListZoneEntry<BlockList>> blockListZones = new Dictionary<Uri, ListZoneEntry<BlockList>>(_blockListUrls.Length);

                foreach (UrlEntry listUrl in _blockListUrls)
                {
                    if (app.AllBlockListZones.TryGetValue(listUrl.Uri!, out BlockList? zone))
                        blockListZones[listUrl.Uri!] = new ListZoneEntry<BlockList>(listUrl, zone);
                }

                _blockListZones = blockListZones;
            }

            {
                Dictionary<Uri, RegexList> regexAllowListZones = new Dictionary<Uri, RegexList>(_regexAllowListUrls.Length);

                foreach (Uri listUrl in _regexAllowListUrls)
                {
                    if (app.AllRegexAllowListZones.TryGetValue(listUrl, out RegexList? zone))
                        regexAllowListZones[listUrl] = zone;
                }

                _regexAllowListZones = regexAllowListZones;
            }

            {
                Dictionary<Uri, ListZoneEntry<RegexList>> regexBlockListZones = new Dictionary<Uri, ListZoneEntry<RegexList>>(_regexBlockListUrls.Length);

                foreach (UrlEntry listUrl in _regexBlockListUrls)
                {
                    if (app.AllRegexBlockListZones.TryGetValue(listUrl.Uri!, out RegexList? zone))
                        regexBlockListZones[listUrl.Uri!] = new ListZoneEntry<RegexList>(listUrl, zone);
                }

                _regexBlockListZones = regexBlockListZones;
            }

            {
                Dictionary<Uri, ListZoneEntry<AdBlockList>> adBlockListZones = new Dictionary<Uri, ListZoneEntry<AdBlockList>>(_adblockListUrls.Length);

                foreach (UrlEntry listUrl in _adblockListUrls)
                {
                    if (app.AllAdBlockListZones.TryGetValue(listUrl.Uri!, out AdBlockList? zone))
                        adBlockListZones[listUrl.Uri!] = new ListZoneEntry<AdBlockList>(listUrl, zone);
                }

                _adBlockListZones = adBlockListZones;
            }
        }

        /// <summary>
        /// The allow list is evaluated first by the DNS server core and always wins over every block
        /// list, so a domain that is both allowed and blocked resolves normally.
        /// </summary>
        /// <param name="domain">The lower cased query domain name.</param>
        public bool IsZoneAllowed(string domain)
        {
            //allowed, allow list zone, allowedRegex, regex allow list zone, adblock list exception
            return App.IsZoneFound(_allowed, domain, out _)
                || App.IsZoneFound(_allowListZones, domain)
                || App.IsMatchFound(_allowedRegex, domain, out _)
                || App.IsMatchFound(_regexAllowListZones, domain)
                || App.IsZoneAllowed(_adBlockListZones, domain);
        }

        /// <param name="domain">The lower cased query domain name.</param>
        public bool IsZoneBlocked(string domain, out string? blockedDomain, out string? blockedRegex, out UrlEntry? listUrl)
        {
            //blocked
            if (App.IsZoneFound(_blocked, domain, out string? foundZone1))
            {
                blockedDomain = foundZone1;
                blockedRegex = null;
                listUrl = _inlineEntry;
                return true;
            }

            //block list zone
            if (App.IsZoneFound(_blockListZones, domain, out string? foundZone2, out UrlEntry? blockListUrl1))
            {
                blockedDomain = foundZone2;
                blockedRegex = null;
                listUrl = blockListUrl1;
                return true;
            }

            //blockedRegex
            if (App.IsMatchFound(_blockedRegex, domain, out string? blockedPattern1))
            {
                blockedDomain = null;
                blockedRegex = blockedPattern1;
                listUrl = _inlineEntry;
                return true;
            }

            //regex block list zone
            if (App.IsMatchFound(_regexBlockListZones, domain, out string? blockedPattern2, out UrlEntry? blockListUrl2))
            {
                blockedDomain = null;
                blockedRegex = blockedPattern2;
                listUrl = blockListUrl2;
                return true;
            }

            //adblock list zone
            if (App.IsZoneBlocked(_adBlockListZones, domain, out string? foundZone3, out UrlEntry? blockListUrl3))
            {
                blockedDomain = foundZone3;
                blockedRegex = null;
                listUrl = blockListUrl3;
                return true;
            }

            blockedDomain = null;
            blockedRegex = null;
            listUrl = null;
            return false;
        }

        #endregion

        #region properties

        public string Name
        { get { return _name; } }

        public bool EnableBlocking
        { get { return _enableBlocking; } }

        public bool AllowTxtBlockingReport
        { get { return _allowTxtBlockingReport; } }

        public CNameTarget CNameTarget
        { get { return _cnameTarget; } }

        /// <summary>
        /// The entry used for matches that did not come from a list URL, carrying this group's
        /// blocking CNAME target.
        /// </summary>
        public UrlEntry InlineEntry
        { get { return _inlineEntry; } }

        public Uri[] AllowListUrls
        { get { return _allowListUrls; } }

        public UrlEntry[] BlockListUrls
        { get { return _blockListUrls; } }

        public Uri[] RegexAllowListUrls
        { get { return _regexAllowListUrls; } }

        public UrlEntry[] RegexBlockListUrls
        { get { return _regexBlockListUrls; } }

        public UrlEntry[] AdblockListUrls
        { get { return _adblockListUrls; } }

        public int BlockedCount
        { get { return _blocked.Count; } }

        public int AllowedCount
        { get { return _allowed.Count; } }

        #endregion
    }
}
