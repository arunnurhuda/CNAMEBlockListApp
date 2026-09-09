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
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Http.Client;

namespace CNAMEBlockList
{
    /// <summary>
    /// Outcome of one attempt to refresh a list from its URL. "Not modified" and "failed" must stay
    /// distinct: a successful check that found no change should reset the update interval, while a
    /// failure should be retried sooner without hammering the origin every minute.
    /// </summary>
    enum ListUpdateResult
    {
        NotModified = 0,
        Downloaded = 1,
        Failed = 2
    }

    /// <summary>
    /// Base class for a downloaded list. Downloading and parsing happen on a background thread only;
    /// the DNS request path never performs I/O. Once parsed, the in memory zone is published with a
    /// single reference assignment so lookups stay lock free while a refresh is in progress.
    /// </summary>
    abstract class ListBase
    {
        #region variables

        protected readonly IDnsServer _dnsServer;
        protected readonly Uri _listUrl;
        protected readonly bool _isAllowList;
        protected readonly bool _isRegexList;
        protected readonly bool _isAdblockList;

        protected readonly string _listFilePath;
        bool _listZoneLoaded;
        DateTime _lastModified;

        volatile bool _isLoading;

        #endregion

        #region constructor

        public ListBase(IDnsServer dnsServer, Uri listUrl, bool isAllowList, bool isRegexList, bool isAdblockList)
        {
            _dnsServer = dnsServer;
            _listUrl = listUrl;
            _isAllowList = isAllowList;
            _isRegexList = isRegexList;
            _isAdblockList = isAdblockList;

            _listFilePath = Path.Combine(Path.Combine(_dnsServer.ApplicationFolder, "blocklists"), Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_listUrl.AbsoluteUri))).ToLowerInvariant());
        }

        #endregion

        #region private

        protected string ListType
        { get { return _isAdblockList ? "adblock" : (_isRegexList ? "regex " : "") + (_isAllowList ? "allow" : "block"); } }

        private async Task<ListUpdateResult> DownloadListFileAsync()
        {
            try
            {
                _dnsServer.WriteLog(App.APP_NAME + " app is downloading " + ListType + " list: " + _listUrl.AbsoluteUri);

                if (_listUrl.IsFile)
                {
                    if (File.Exists(_listFilePath))
                    {
                        if (File.GetLastWriteTimeUtc(_listUrl.LocalPath) <= File.GetLastWriteTimeUtc(_listFilePath))
                        {
                            _dnsServer.WriteLog(App.APP_NAME + " app successfully checked for a new update of the " + ListType + " list: " + _listUrl.AbsoluteUri);
                            return ListUpdateResult.NotModified;
                        }
                    }

                    File.Copy(_listUrl.LocalPath, _listFilePath, true);
                    _lastModified = File.GetLastWriteTimeUtc(_listFilePath);

                    _dnsServer.WriteLog(App.APP_NAME + " app successfully downloaded " + ListType + " list (" + WebUtilities.GetFormattedSize(new FileInfo(_listFilePath).Length) + "): " + _listUrl.AbsoluteUri);
                    return ListUpdateResult.Downloaded;
                }

                HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
                handler.Proxy = _dnsServer.Proxy;
                handler.NetworkType = HttpClientNetworkHandler.GetNetworkType(_dnsServer.IPv6Mode);
                handler.DnsClient = _dnsServer;

                using (HttpClient http = new HttpClient(handler))
                {
                    if (File.Exists(_listFilePath))
                        http.DefaultRequestHeaders.IfModifiedSince = File.GetLastWriteTimeUtc(_listFilePath);

                    http.DefaultRequestHeaders.UserAgent.TryParseAdd("Technitium DNS Server");

                    HttpResponseMessage httpResponse = await http.GetAsync(_listUrl, HttpCompletionOption.ResponseHeadersRead);
                    switch (httpResponse.StatusCode)
                    {
                        case HttpStatusCode.OK:
                            string listDownloadFilePath = _listFilePath + ".downloading";

                            await using (FileStream fS = new FileStream(listDownloadFilePath, FileMode.Create, FileAccess.Write))
                            {
                                await using (Stream httpStream = await httpResponse.Content.ReadAsStreamAsync())
                                {
                                    //copy stream with idle timeout
                                    await httpStream.CopyToAsync(fS, TimeSpan.FromSeconds(60));
                                }
                            }

                            File.Move(listDownloadFilePath, _listFilePath, true);

                            if (httpResponse.Content.Headers.LastModified is null)
                            {
                                _lastModified = DateTime.UtcNow;
                            }
                            else
                            {
                                _lastModified = httpResponse.Content.Headers.LastModified.Value.UtcDateTime;
                                File.SetLastWriteTimeUtc(_listFilePath, _lastModified);
                            }

                            _dnsServer.WriteLog(App.APP_NAME + " app successfully downloaded " + ListType + " list (" + WebUtilities.GetFormattedSize(new FileInfo(_listFilePath).Length) + "): " + _listUrl.AbsoluteUri);
                            return ListUpdateResult.Downloaded;

                        case HttpStatusCode.NotModified:
                            _dnsServer.WriteLog(App.APP_NAME + " app successfully checked for a new update of the " + ListType + " list: " + _listUrl.AbsoluteUri);
                            return ListUpdateResult.NotModified;

                        default:
                            throw new HttpRequestException((int)httpResponse.StatusCode + " " + httpResponse.ReasonPhrase);
                    }
                }
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app failed to download " + ListType + " list and will use previously downloaded file (if available): " + _listUrl.AbsoluteUri, ex);
                return ListUpdateResult.Failed;
            }
        }

        #endregion

        #region protected

        protected abstract void LoadListZone();

        #endregion

        #region public

        public async Task LoadAsync()
        {
            if (_isLoading)
                return;

            _isLoading = true;

            try
            {
                if (File.Exists(_listFilePath))
                {
                    _lastModified = File.GetLastWriteTimeUtc(_listFilePath);

                    if (_listUrl.IsFile && (File.GetLastWriteTimeUtc(_listUrl.LocalPath) > _lastModified))
                    {
                        File.Copy(_listUrl.LocalPath, _listFilePath, true);
                        _lastModified = File.GetLastWriteTimeUtc(_listFilePath);

                        LoadListZone();
                        _listZoneLoaded = true;
                    }
                    else if (!_listZoneLoaded)
                    {
                        LoadListZone();
                        _listZoneLoaded = true;
                    }
                }
                else
                {
                    if (await DownloadListFileAsync() == ListUpdateResult.Downloaded)
                    {
                        LoadListZone();
                        _listZoneLoaded = true;
                    }
                }
            }
            finally
            {
                _isLoading = false;
            }
        }

        public async Task<ListUpdateResult> UpdateAsync()
        {
            ListUpdateResult result = await DownloadListFileAsync();

            if (result == ListUpdateResult.Downloaded)
            {
                LoadListZone();
                _listZoneLoaded = true;
            }

            return result;
        }

        #endregion

        #region properties

        public DateTime LastModified
        { get { return _lastModified; } }

        #endregion
    }

    /// <summary>
    /// A hosts file or plain domain list.
    /// </summary>
    sealed class BlockList : ListBase
    {
        #region variables

        readonly static char[] _popWordSeperator = new char[] { ' ', '\t' };

        //replaced wholesale on reload; readers never see a partially built set
        HashSet<string> _listZone = [];

        #endregion

        #region constructor

        public BlockList(IDnsServer dnsServer, Uri listUrl, bool isAllowList)
            : base(dnsServer, listUrl, isAllowList, false, false)
        { }

        #endregion

        #region private

        private static string PopWord(ref string line)
        {
            if (line.Length == 0)
                return line;

            line = line.TrimStart(_popWordSeperator);

            int i = line.IndexOfAny(_popWordSeperator);
            string word;

            if (i < 0)
            {
                word = line;
                line = "";
            }
            else
            {
                word = line.Substring(0, i);
                line = line.Substring(i + 1);
            }

            return word;
        }

        private Queue<string> ReadListFile()
        {
            Queue<string> domains = new Queue<string>();

            try
            {
                _dnsServer.WriteLog(App.APP_NAME + " app is reading " + ListType + " list from: " + _listUrl.AbsoluteUri);

                using (FileStream fS = new FileStream(_listFilePath, FileMode.Open, FileAccess.Read))
                {
                    StreamReader sR = new StreamReader(fS, true);
                    char[] trimSeperator = new char[] { ' ', '\t', '*', '.' };
                    string? line;
                    string firstWord;
                    string secondWord;
                    string hostname;

                    while (true)
                    {
                        line = sR.ReadLine();
                        if (line is null)
                            break; //eof

                        line = line.TrimStart(trimSeperator);

                        if (line.Length == 0)
                            continue; //skip empty line

                        if (line.StartsWith('#'))
                            continue; //skip comment line

                        firstWord = PopWord(ref line);

                        if (line.Length == 0)
                        {
                            hostname = firstWord;
                        }
                        else
                        {
                            secondWord = PopWord(ref line);

                            if ((secondWord.Length == 0) || secondWord.StartsWith('#'))
                                hostname = firstWord;
                            else
                                hostname = secondWord;
                        }

                        switch (hostname.Trim('.').ToLowerInvariant())
                        {
                            case "":
                            case "localhost":
                            case "localhost.localdomain":
                            case "local":
                            case "broadcasthost":
                            case "ip6-localhost":
                            case "ip6-loopback":
                            case "ip6-localnet":
                            case "ip6-mcastprefix":
                            case "ip6-allnodes":
                            case "ip6-allrouters":
                            case "ip6-allhosts":
                                continue; //skip these hostnames
                        }

                        string? domain = App.NormalizeListDomain(hostname);
                        if (domain is null)
                            continue;

                        domains.Enqueue(domain);
                    }
                }

                _dnsServer.WriteLog(App.APP_NAME + " app read " + ListType + " list file (" + domains.Count + " domains) from: " + _listUrl.AbsoluteUri);
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app failed to read " + ListType + " list from: " + _listUrl.AbsoluteUri, ex);
            }

            return domains;
        }

        #endregion

        #region protected

        protected override void LoadListZone()
        {
            Queue<string> listQueue = ReadListFile();
            HashSet<string> listZone = new HashSet<string>(listQueue.Count, StringComparer.Ordinal);

            while (listQueue.Count > 0)
                listZone.Add(listQueue.Dequeue());

            //atomic swap: in flight lookups keep using the previous set
            _listZone = listZone;
        }

        #endregion

        #region public

        public bool IsZoneFound(string domain, out string? foundZone)
        {
            return App.IsZoneFound(_listZone, domain, out foundZone);
        }

        #endregion

        #region properties

        public int Count
        { get { return _listZone.Count; } }

        #endregion
    }

    /// <summary>
    /// A list of regex patterns, one per line.
    /// </summary>
    sealed class RegexList : ListBase
    {
        #region variables

        IReadOnlyList<Regex> _regexListZone = [];

        #endregion

        #region constructor

        public RegexList(IDnsServer dnsServer, Uri listUrl, bool isAllowList)
            : base(dnsServer, listUrl, isAllowList, true, false)
        { }

        #endregion

        #region private

        private Queue<string> ReadRegexListFile()
        {
            Queue<string> regices = new Queue<string>();

            try
            {
                _dnsServer.WriteLog(App.APP_NAME + " app is reading " + ListType + " list from: " + _listUrl.AbsoluteUri);

                using (FileStream fS = new FileStream(_listFilePath, FileMode.Open, FileAccess.Read))
                {
                    StreamReader sR = new StreamReader(fS, true);
                    char[] trimSeperator = new char[] { ' ', '\t' };
                    string? line;

                    while (true)
                    {
                        line = sR.ReadLine();
                        if (line is null)
                            break; //eof

                        line = line.TrimStart(trimSeperator);

                        if (line.Length == 0)
                            continue; //skip empty line

                        if (line.StartsWith('#'))
                            continue; //skip comment line

                        regices.Enqueue(line);
                    }
                }

                _dnsServer.WriteLog(App.APP_NAME + " app read " + ListType + " list file (" + regices.Count + " regex patterns) from: " + _listUrl.AbsoluteUri);
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app failed to read " + ListType + " list from: " + _listUrl.AbsoluteUri, ex);
            }

            return regices;
        }

        #endregion

        #region protected

        protected override void LoadListZone()
        {
            Queue<string> regexPatterns = ReadRegexListFile();
            List<Regex> regexListZone = new List<Regex>(regexPatterns.Count);

            while (regexPatterns.Count > 0)
            {
                try
                {
                    //compiled once at load time so the request path only runs the matcher
                    regexListZone.Add(new Regex(regexPatterns.Dequeue(), RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled));
                }
                catch (RegexParseException ex)
                {
                    _dnsServer.WriteLog(ex);
                }
            }

            _regexListZone = regexListZone;
        }

        #endregion

        #region public

        public bool IsMatchFound(string domain, out string? matchingPattern)
        {
            return App.IsMatchFound(_regexListZone, domain, out matchingPattern);
        }

        #endregion

        #region properties

        public int Count
        { get { return _regexListZone.Count; } }

        #endregion
    }

    /// <summary>
    /// An Adblock Plus syntax list, supporting both blocking (||domain^) and exception (@@||domain^)
    /// rules.
    /// </summary>
    sealed class AdBlockList : ListBase
    {
        #region variables

        HashSet<string> _allowedListZone = [];
        HashSet<string> _blockedListZone = [];

        #endregion

        #region constructor

        public AdBlockList(IDnsServer dnsServer, Uri listUrl)
            : base(dnsServer, listUrl, false, false, true)
        { }

        #endregion

        #region private

        private void ReadAdblockListFile(out Queue<string> allowedDomains, out Queue<string> blockedDomains)
        {
            allowedDomains = new Queue<string>();
            blockedDomains = new Queue<string>();

            try
            {
                _dnsServer.WriteLog(App.APP_NAME + " app is reading " + ListType + " list from: " + _listUrl.AbsoluteUri);

                using (FileStream fS = new FileStream(_listFilePath, FileMode.Open, FileAccess.Read))
                {
                    StreamReader sR = new StreamReader(fS, true);
                    char[] trimSeperator = new char[] { ' ', '\t' };
                    string? line;

                    static bool TryReadRule(string line, int prefixLength, out string domain)
                    {
                        int i = line.IndexOf('^');

                        if (i > -1)
                        {
                            string name = line.Substring(prefixLength, i - prefixLength);
                            string options = line.Substring(i + 1);

                            if ((options.Length == 0) || (options.StartsWith('$') && (options.Contains("doc") || options.Contains("all"))))
                            {
                                string? normalized = App.NormalizeListDomain(name);
                                if (normalized is not null)
                                {
                                    domain = normalized;
                                    return true;
                                }
                            }
                        }
                        else
                        {
                            string? normalized = App.NormalizeListDomain(line.Substring(prefixLength));
                            if (normalized is not null)
                            {
                                domain = normalized;
                                return true;
                            }
                        }

                        domain = string.Empty;
                        return false;
                    }

                    while (true)
                    {
                        line = sR.ReadLine();
                        if (line is null)
                            break; //eof

                        line = line.TrimStart(trimSeperator);

                        if (line.Length == 0)
                            continue; //skip empty line

                        if (line.StartsWith('!'))
                            continue; //skip comment line

                        if (line.StartsWith("@@||"))
                        {
                            if (TryReadRule(line, 4, out string domain))
                                allowedDomains.Enqueue(domain);
                        }
                        else if (line.StartsWith("||"))
                        {
                            if (TryReadRule(line, 2, out string domain))
                                blockedDomains.Enqueue(domain);
                        }
                    }
                }

                _dnsServer.WriteLog(App.APP_NAME + " app read " + ListType + " list file (" + (allowedDomains.Count + blockedDomains.Count) + " domains) from: " + _listUrl.AbsoluteUri);
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app failed to read " + ListType + " list from: " + _listUrl.AbsoluteUri, ex);
            }
        }

        #endregion

        #region protected

        protected override void LoadListZone()
        {
            ReadAdblockListFile(out Queue<string> allowedDomains, out Queue<string> blockedDomains);

            HashSet<string> allowedListZone = new HashSet<string>(allowedDomains.Count, StringComparer.Ordinal);
            HashSet<string> blockedListZone = new HashSet<string>(blockedDomains.Count, StringComparer.Ordinal);

            while (allowedDomains.Count > 0)
                allowedListZone.Add(allowedDomains.Dequeue());

            while (blockedDomains.Count > 0)
                blockedListZone.Add(blockedDomains.Dequeue());

            _allowedListZone = allowedListZone;
            _blockedListZone = blockedListZone;
        }

        #endregion

        #region public

        public bool IsZoneAllowed(string domain, out string? foundZone)
        {
            return App.IsZoneFound(_allowedListZone, domain, out foundZone);
        }

        public bool IsZoneBlocked(string domain, out string? foundZone)
        {
            return App.IsZoneFound(_blockedListZone, domain, out foundZone);
        }

        #endregion

        #region properties

        public int BlockedCount
        { get { return _blockedListZone.Count; } }

        public int AllowedCount
        { get { return _allowedListZone.Count; } }

        #endregion
    }
}
