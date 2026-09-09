using DnsServerCore.ApplicationCommon;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;

namespace CNAMEBlockList.Tests
{
    /// <summary>
    /// Minimal in-memory <see cref="IDnsServer"/> used to drive the app in tests. Every app folder is
    /// unique per instance so parallel tests cannot share block list cache files.
    /// </summary>
    sealed class TestDnsServer : IDnsServer, IDisposable
    {
        readonly string _applicationFolder;
        readonly List<string> _logs = new List<string>();

        public TestDnsServer()
        {
            _applicationFolder = Path.Combine(Path.GetTempPath(), "cnameblocklist-tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_applicationFolder);
        }

        public IReadOnlyList<string> Logs
        {
            get
            {
                lock (_logs)
                    return _logs.ToArray();
            }
        }

        //answers served to the app's blocking CNAME target resolution, keyed by "name|type"
        readonly Dictionary<string, DnsResourceRecord[]> _directAnswers = new Dictionary<string, DnsResourceRecord[]>(StringComparer.OrdinalIgnoreCase);

        int _directQueryCount;

        public int DirectQueryCount
        { get { return Volatile.Read(ref _directQueryCount); } }

        /// <summary>
        /// Registers the answer section returned by <see cref="DirectQueryAsync"/> for a question.
        /// </summary>
        public void SetDirectAnswer(string name, DnsResourceRecordType type, params DnsResourceRecord[] answer)
        {
            lock (_directAnswers)
                _directAnswers[name + "|" + type] = answer;
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _directQueryCount);

            DnsResourceRecord[]? answer;

            lock (_directAnswers)
            {
                if (!_directAnswers.TryGetValue(question.Name + "|" + question.Type, out answer))
                    answer = null;
            }

            return Task.FromResult(new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], answer));
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public void WriteLog(string message)
        {
            lock (_logs)
                _logs.Add(message);
        }

        public void WriteLog(Exception ex)
        {
            lock (_logs)
                _logs.Add(ex.ToString());
        }

        public void WriteLog(string message, Exception ex)
        {
            lock (_logs)
                _logs.Add(message + " " + ex.ToString());
        }

        public string ApplicationName
        { get { return "CNAMEBlockListApp"; } }

        public string ApplicationFolder
        { get { return _applicationFolder; } }

        public string ServerDomain
        { get { return "dns-test.local"; } }

        public MailAddress ResponsiblePerson
        { get { return new MailAddress("hostmaster@dns-test.local"); } }

        public IDnsCache DnsCache
        { get { throw new NotSupportedException(); } }

        public NetProxy? Proxy
        { get { return null; } }

        public IPv6Mode IPv6Mode
        { get { return IPv6Mode.Disabled; } }

        public ushort UdpPayloadSize
        { get { return 1232; } }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(_applicationFolder))
                    Directory.Delete(_applicationFolder, true);
            }
            catch
            { }
        }
    }
}
