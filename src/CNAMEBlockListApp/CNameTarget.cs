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

using System;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace CNAMEBlockList
{
    /// <summary>
    /// Immutable, pre-built blocking CNAME target.
    /// </summary>
    /// <remarks>
    /// Technitium stores domain names in their relative (no trailing dot) form; the trailing dot only
    /// exists in the presentation format and the root label is added by the wire serializer. So the user
    /// may configure "safe.gig.net.id." (presentation form) but the value handed to
    /// <see cref="DnsCNAMERecordData"/> must be "safe.gig.net.id", otherwise
    /// <c>DnsClient.IsDomainNameValid()</c> rejects it for having a zero length label.
    /// </remarks>
    sealed class CNameTarget
    {
        #region variables

        public const string DEFAULT_TARGET = "safe.gig.net.id.";

        readonly string _name;                  //internal/relative form e.g. "safe.gig.net.id"
        readonly DnsCNAMERecordData _recordData; //pre-built once, immutable, shared by every request

        #endregion

        #region constructor

        private CNameTarget(string name)
        {
            _name = name;
            _recordData = new DnsCNAMERecordData(name);
        }

        #endregion

        #region static

        /// <summary>
        /// Normalizes a user supplied blocking CNAME hostname and pre-builds its record data.
        /// </summary>
        /// <param name="value">The configured hostname, with or without a trailing dot, any case.</param>
        /// <param name="propertyName">Config property name used in error messages.</param>
        public static CNameTarget Parse(string? value, string propertyName)
        {
            return new CNameTarget(Normalize(value, propertyName));
        }

        /// <summary>
        /// Normalizes a hostname to the internal form used by Technitium: trimmed, IDN converted to
        /// ASCII, lower cased and without any trailing dot.
        /// </summary>
        public static string Normalize(string? value, string propertyName)
        {
            if (value is null)
                throw new InvalidOperationException("The '" + propertyName + "' config property is required.");

            string domain = value.Trim();

            //drop the presentation format root label; TrimEnd also collapses an accidental ".." at the end
            domain = domain.TrimEnd('.');

            if (domain.Length == 0)
                throw new InvalidOperationException("The '" + propertyName + "' config property must be a valid DNS hostname and cannot be the root zone: '" + value + "'");

            if (domain.StartsWith('.'))
                throw new InvalidOperationException("The '" + propertyName + "' config property must not start with a dot: '" + value + "'");

            if (DnsClient.IsDomainNameUnicode(domain))
                domain = DnsClient.ConvertDomainNameToAscii(domain);

            //DNS names are case insensitive; store lower case so comparisons stay allocation free
            domain = domain.ToLowerInvariant();

            if (domain.Contains('*'))
                throw new InvalidOperationException("The '" + propertyName + "' config property cannot contain a wildcard label: '" + value + "'");

            if (IPAddress.TryParse(domain, out _))
                throw new InvalidOperationException("The '" + propertyName + "' config property must be a DNS hostname and not an IP address: '" + value + "'");

            //throws DnsClientException with the exact reason (label length, illegal char, total length, empty label)
            DnsClient.IsDomainNameValid(domain, true);

            //DnsClient.IsDomainNameValid() also accepts '_' and '/' because those are legal in DNS
            //names generally (underscore labels, RFC 2317 reverse delegation). A blocking CNAME target
            //has to be a real host name, so apply the stricter RFC 1123 LDH rule on top.
            if (!IsValidHostname(domain))
                throw new InvalidOperationException("The '" + propertyName + "' config property must be a valid DNS hostname (letters, digits and hyphens per label): '" + value + "'");

            return domain;
        }

        /// <summary>
        /// RFC 1123 host name check: every label is letters/digits/hyphen and does not start or end
        /// with a hyphen.
        /// </summary>
        internal static bool IsValidHostname(string domain)
        {
            int labelStart = 0;

            while (labelStart <= domain.Length)
            {
                int labelEnd = domain.IndexOf('.', labelStart);
                if (labelEnd < 0)
                    labelEnd = domain.Length;

                int labelLength = labelEnd - labelStart;

                if (labelLength == 0)
                    return false;

                if ((domain[labelStart] == '-') || (domain[labelEnd - 1] == '-'))
                    return false;

                for (int i = labelStart; i < labelEnd; i++)
                {
                    char c = domain[i];

                    if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || ((c >= '0') && (c <= '9')) || (c == '-'))
                        continue;

                    return false;
                }

                if (labelEnd == domain.Length)
                    return true;

                labelStart = labelEnd + 1;
            }

            return false;
        }

        #endregion

        #region properties

        /// <summary>
        /// The internal/relative name, e.g. "safe.gig.net.id".
        /// </summary>
        public string Name
        { get { return _name; } }

        /// <summary>
        /// The presentation format name including the root label, e.g. "safe.gig.net.id.".
        /// </summary>
        public string PresentationName
        { get { return _name + "."; } }

        /// <summary>
        /// The shared, immutable CNAME record data used to answer blocked queries.
        /// </summary>
        public DnsCNAMERecordData RecordData
        { get { return _recordData; } }

        #endregion
    }
}
