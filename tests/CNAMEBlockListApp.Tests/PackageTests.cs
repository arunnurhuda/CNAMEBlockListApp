using DnsServerCore.ApplicationCommon;
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace CNAMEBlockList.Tests
{
    /// <summary>
    /// Verifies the installable ZIP the way the Technitium DNS Server itself loads an app package:
    /// DnsApplicationAssemblyLoadContext discovers assemblies by scanning the extracted app folder for
    /// "*.deps.json" files, loads the matching DLL into a collectible load context, and
    /// DnsApplication then instantiates every exported type that implements IDnsApplication.
    /// </summary>
    [Trait("Category", "Package")]
    public sealed class PackageTests : IDisposable
    {
        #region variables

        readonly string _extractFolder;
        readonly TestDnsServer _dnsServer = new TestDnsServer();

        #endregion

        #region constructor

        public PackageTests()
        {
            _extractFolder = Path.Combine(Path.GetTempPath(), "cnameblocklist-package", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_extractFolder);
        }

        #endregion

        #region private

        static string GetPackagePath()
        {
            string? fromEnv = Environment.GetEnvironmentVariable("CNAMEBLOCKLIST_PACKAGE");

            if (!string.IsNullOrEmpty(fromEnv))
                return fromEnv;

            //tests/CNAMEBlockListApp.Tests/bin/Release/net10.0 -> repo root
            string path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "output", "CNAMEBlockListApp.zip"));

            return path;
        }

        /// <summary>
        /// Mirrors DnsServerCore.Dns.Applications.DnsApplicationAssemblyLoadContext: resolve from the
        /// app's own deps.json first, then fall back to the host's load context for the shared
        /// Technitium assemblies.
        /// </summary>
        sealed class AppLoadContext : AssemblyLoadContext
        {
            readonly AssemblyDependencyResolver _resolver;

            public AppLoadContext(string appDllPath)
                : base(isCollectible: true)
            {
                _resolver = new AssemblyDependencyResolver(appDllPath);
            }

            protected override Assembly? Load(AssemblyName assemblyName)
            {
                string? resolved = _resolver.ResolveAssemblyToPath(assemblyName);

                if (!string.IsNullOrEmpty(resolved) && File.Exists(resolved))
                    return LoadFromAssemblyPath(resolved);

                //not shipped in the package: the DNS server host provides it
                return null;
            }
        }

        #endregion

        #region tests

        [Fact]
        public void Package_HasTheStructureTechnitiumExpects()
        {
            string packagePath = GetPackagePath();
            Assert.True(File.Exists(packagePath), "Package not found at '" + packagePath + "'. Run build.ps1 first, or set CNAMEBLOCKLIST_PACKAGE.");

            using ZipArchive zip = ZipFile.OpenRead(packagePath);

            HashSet<string> entries = new HashSet<string>(StringComparer.Ordinal);

            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                //Technitium extracts the archive straight into the app folder, so everything the
                //loader needs must sit at the archive root
                Assert.DoesNotContain("/", entry.FullName);
                Assert.DoesNotContain("\\", entry.FullName);

                entries.Add(entry.FullName);
            }

            //the deps.json is what makes the assembly discoverable at all
            Assert.Contains("CNAMEBlockListApp.deps.json", entries);
            Assert.Contains("CNAMEBlockListApp.dll", entries);
            Assert.Contains("dnsApp.config", entries);
            Assert.Contains("TechnitiumLibrary.IO.dll", entries);
        }

        [Fact]
        public void Package_DepsJsonNamesTheAppAssembly()
        {
            using ZipArchive zip = ZipFile.OpenRead(GetPackagePath());

            ZipArchiveEntry? depsEntry = zip.GetEntry("CNAMEBlockListApp.deps.json");
            Assert.NotNull(depsEntry);

            using Stream stream = depsEntry!.Open();
            using JsonDocument deps = JsonDocument.Parse(stream);

            JsonElement targets = deps.RootElement.GetProperty("targets");
            JsonElement target = targets.GetProperty(".NETCoreApp,Version=v10.0");

            bool foundRuntimeDll = false;

            foreach (JsonProperty library in target.EnumerateObject())
            {
                if (library.Value.TryGetProperty("runtime", out JsonElement runtime))
                {
                    foreach (JsonProperty file in runtime.EnumerateObject())
                    {
                        if (file.Name == "CNAMEBlockListApp.dll")
                            foundRuntimeDll = true;
                    }
                }
            }

            Assert.True(foundRuntimeDll, "deps.json does not declare CNAMEBlockListApp.dll as a runtime assembly.");
        }

        [Fact]
        public void Package_ShippedConfigIsParsable()
        {
            using ZipArchive zip = ZipFile.OpenRead(GetPackagePath());

            ZipArchiveEntry? configEntry = zip.GetEntry("dnsApp.config");
            Assert.NotNull(configEntry);

            using StreamReader sR = new StreamReader(configEntry!.Open());
            string config = sR.ReadToEnd();

            using JsonDocument document = JsonDocument.Parse(config, new JsonDocumentOptions() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

            Assert.Equal("safe.gig.net.id.", document.RootElement.GetProperty("blockingCNAME").GetString());
            Assert.True(document.RootElement.GetProperty("enableBlocking").GetBoolean());
            Assert.Equal(30, document.RootElement.GetProperty("blockingAnswerTtl").GetInt32());
        }

        [Fact]
        public async Task Package_LoadsAndAnswersWithCName_ExactlyAsTheDnsServerWould()
        {
            ZipFile.ExtractToDirectory(GetPackagePath(), _extractFolder);

            //step 1: assembly discovery, as DnsApplicationAssemblyLoadContext does it
            string[] depsFiles = Directory.GetFiles(_extractFolder, "*.deps.json", SearchOption.TopDirectoryOnly);
            Assert.Single(depsFiles);

            string dllName = Path.GetFileNameWithoutExtension(Path.GetFileNameWithoutExtension(depsFiles[0]));
            string dllPath = Path.Combine(_extractFolder, dllName + ".dll");
            Assert.True(File.Exists(dllPath), "deps.json has no matching DLL: " + dllPath);

            AppLoadContext context = new AppLoadContext(dllPath);

            Assembly appAssembly;

            using (FileStream fS = new FileStream(dllPath, FileMode.Open, FileAccess.Read))
                appAssembly = context.LoadFromStream(fS);

            //step 2: type discovery and instantiation, as DnsApplication does it
            IDnsApplication? application = null;

            foreach (Type classType in appAssembly.ExportedTypes)
            {
                foreach (Type interfaceType in classType.GetInterfaces())
                {
                    if (interfaceType == typeof(IDnsApplication))
                    {
                        application = Activator.CreateInstance(classType) as IDnsApplication;
                        break;
                    }
                }

                if (application is not null)
                    break;
            }

            Assert.NotNull(application);
            Assert.IsAssignableFrom<IDnsRequestBlockingHandler>(application);

            using (application)
            {
                IDnsRequestBlockingHandler blockingHandler = (IDnsRequestBlockingHandler)application!;

                //step 3: initialize with a local config (the shipped one would download the real list)
                await application.InitializeAsync(_dnsServer, """
                {
                  "enableBlocking": true,
                  "blockingAnswerTtl": 30,
                  "blockingCNAME": "safe.gig.net.id.",
                  "blocked": [ "xnxx.com" ],
                  "allowed": [ "allowed-domain.com" ]
                }
                """);

                Assert.Contains("CNAME", application.Description, StringComparison.OrdinalIgnoreCase);

                IPEndPoint client = new IPEndPoint(IPAddress.Parse("192.168.1.50"), 34567);

                //step 4: a blocked query answers with the CNAME
                foreach (DnsResourceRecordType type in new[] { DnsResourceRecordType.A, DnsResourceRecordType.AAAA, DnsResourceRecordType.CNAME })
                {
                    DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.xnxx.com", type, DnsClass.IN)]);

                    Assert.False(await blockingHandler.IsAllowedAsync(request, client));

                    DnsDatagram? response = await blockingHandler.ProcessRequestAsync(request, client);

                    Assert.NotNull(response);
                    Assert.Equal(DnsResponseCode.NoError, response!.RCODE);
                    Assert.Single(response.Answer);
                    Assert.Equal(DnsResourceRecordType.CNAME, response.Answer[0].Type);
                    Assert.Equal("www.xnxx.com", response.Answer[0].Name);
                    Assert.Equal("safe.gig.net.id", ((DnsCNAMERecordData)response.Answer[0].RDATA).Domain);
                }

                //step 5: an unrelated domain is left alone
                DnsDatagram normal = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("google.com", DnsResourceRecordType.A, DnsClass.IN)]);

                Assert.False(await blockingHandler.IsAllowedAsync(normal, client));
                Assert.Null(await blockingHandler.ProcessRequestAsync(normal, client));
            }

            context.Unload();
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            _dnsServer.Dispose();

            try
            {
                if (Directory.Exists(_extractFolder))
                    Directory.Delete(_extractFolder, true);
            }
            catch
            { }
        }

        #endregion
    }
}
