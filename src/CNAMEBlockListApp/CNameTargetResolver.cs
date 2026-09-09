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
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace CNAMEBlockList
{
    /// <summary>
    /// Keeps the resolved A/AAAA records of one blocking CNAME target in memory so a blocked answer
    /// can carry the address alongside the CNAME, the way an AdGuard Home DNS rewrite does.
    /// </summary>
    /// <remarks>
    /// Resolution happens on a background task only. The DNS request path just reads a pre-built,
    /// immutable record array, so it never blocks on a query.
    /// </remarks>
    sealed class CNameTargetResolver
    {
        #region variables

        readonly IDnsServer _dnsServer;
        readonly string _target;

        //pre-built answer records, replaced wholesale by an atomic reference assignment
        DnsResourceRecord[] _aRecords = [];
        DnsResourceRecord[] _aaaaRecords = [];

        DateTime _lastResolvedOn = DateTime.MinValue;
        volatile bool _resolving;

        #endregion

        #region constructor

        public CNameTargetResolver(IDnsServer dnsServer, string target)
        {
            _dnsServer = dnsServer;
            _target = target;
        }

        #endregion

        #region private

        /// <summary>
        /// Rebuilds the resolved chain with a fixed TTL so the blocked answer is stable and does not
        /// leak the cache's decaying TTL. Records are kept in order, preserving any CNAME hops, so
        /// the answer stays a valid chain.
        /// </summary>
        private static DnsResourceRecord[] BuildRecords(DnsDatagram response, DnsResourceRecordType addressType, uint ttl)
        {
            if ((response is null) || (response.RCODE != DnsResponseCode.NoError) || (response.Answer.Count == 0))
                return [];

            List<DnsResourceRecord> records = new List<DnsResourceRecord>(response.Answer.Count);
            bool foundAddress = false;

            foreach (DnsResourceRecord record in response.Answer)
            {
                if (record.Type == DnsResourceRecordType.CNAME)
                {
                    records.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, ttl, record.RDATA));
                }
                else if (record.Type == addressType)
                {
                    records.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, ttl, record.RDATA));
                    foundAddress = true;
                }
            }

            //a chain that never reaches an address is useless here; fall back to the CNAME only
            return foundAddress ? records.ToArray() : [];
        }

        private async Task<DnsResourceRecord[]> QueryAsync(DnsResourceRecordType type, uint ttl)
        {
            try
            {
                DnsDatagram response = await _dnsServer.DirectQueryAsync(new DnsQuestionRecord(_target, type, DnsClass.IN), 5000);

                return BuildRecords(response, type, ttl);
            }
            catch (Exception ex)
            {
                _dnsServer.WriteLog(App.APP_NAME + " app failed to resolve the blocking CNAME target " + _target + " for " + type + " records; blocked answers will carry the CNAME only until this succeeds.", ex);
                return [];
            }
        }

        #endregion

        #region public

        /// <summary>
        /// Re-resolves the target unless it was resolved within <paramref name="minInterval"/>.
        /// </summary>
        public async Task RefreshAsync(uint ttl, TimeSpan minInterval, bool force = false)
        {
            if (_resolving)
                return;

            if (!force && (DateTime.UtcNow < _lastResolvedOn.Add(minInterval)))
                return;

            _resolving = true;

            try
            {
                DnsResourceRecord[] aRecords = await QueryAsync(DnsResourceRecordType.A, ttl);
                DnsResourceRecord[] aaaaRecords = await QueryAsync(DnsResourceRecordType.AAAA, ttl);

                //keep the last good answer when a refresh fails, so a transient upstream failure
                //never downgrades a working block page
                if (aRecords.Length > 0)
                    _aRecords = aRecords;

                if (aaaaRecords.Length > 0)
                    _aaaaRecords = aaaaRecords;

                _lastResolvedOn = DateTime.UtcNow;
            }
            finally
            {
                _resolving = false;
            }
        }

        /// <summary>
        /// The records to append after the blocking CNAME, or an empty array when the target has not
        /// resolved yet.
        /// </summary>
        public DnsResourceRecord[] GetRecords(DnsResourceRecordType type)
        {
            return type switch
            {
                DnsResourceRecordType.A => _aRecords,
                DnsResourceRecordType.AAAA => _aaaaRecords,
                _ => []
            };
        }

        #endregion

        #region properties

        public string Target
        { get { return _target; } }

        public int ARecordCount
        { get { return _aRecords.Length; } }

        public int AaaaRecordCount
        { get { return _aaaaRecords.Length; } }

        #endregion
    }
}
