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

using System.IO;
using System.Text.Json;

namespace CNAMEBlockList
{
    /// <summary>
    /// A block list URL together with the blocking CNAME target used for the domains it contributes.
    /// Mirrors the Advanced Blocking app's per URL override, where it overrides the blocking
    /// addresses instead.
    /// </summary>
    sealed class UrlEntry
    {
        #region variables

        readonly System.Uri? _uri;
        readonly CNameTarget _cnameTarget;

        #endregion

        #region constructor

        /// <param name="uri">The list URL, or <c>null</c> for matches from the inline config arrays.</param>
        public UrlEntry(System.Uri? uri, CNameTarget cnameTarget)
        {
            _uri = uri;
            _cnameTarget = cnameTarget;
        }

        /// <summary>
        /// Reads either a plain URL string, or an object of the form
        /// <c>{ "url": "...", "blockingCNAME": "..." }</c>.
        /// </summary>
        public UrlEntry(JsonElement jsonUrl, CNameTarget groupCNameTarget)
        {
            switch (jsonUrl.ValueKind)
            {
                case JsonValueKind.String:
                    _uri = new System.Uri(jsonUrl.GetString()!);
                    _cnameTarget = groupCNameTarget;
                    break;

                case JsonValueKind.Object:
                    _uri = new System.Uri(jsonUrl.GetProperty("url").GetString()!);

                    if (jsonUrl.TryGetProperty("blockingCNAME", out JsonElement jsonCName) && (jsonCName.ValueKind == JsonValueKind.String))
                        _cnameTarget = CNameTarget.Parse(jsonCName.GetString(), "blockListUrls[" + _uri.AbsoluteUri + "].blockingCNAME");
                    else
                        _cnameTarget = groupCNameTarget;

                    break;

                default:
                    throw new InvalidDataException("Unexpected URL format: " + jsonUrl.ValueKind);
            }
        }

        #endregion

        #region properties

        public System.Uri? Uri
        { get { return _uri; } }

        public CNameTarget CNameTarget
        { get { return _cnameTarget; } }

        #endregion
    }

    /// <summary>
    /// Pairs a loaded list zone with the URL entry it came from, so a match can report which list and
    /// which blocking CNAME applies.
    /// </summary>
    sealed class ListZoneEntry<T> where T : ListBase
    {
        #region variables

        readonly UrlEntry _urlEntry;
        readonly T _list;

        #endregion

        #region constructor

        public ListZoneEntry(UrlEntry urlEntry, T list)
        {
            _urlEntry = urlEntry;
            _list = list;
        }

        #endregion

        #region properties

        public UrlEntry UrlEntry
        { get { return _urlEntry; } }

        public T List
        { get { return _list; } }

        #endregion
    }
}
