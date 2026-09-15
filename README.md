# CNAMEBlockListApp

A standalone [Technitium DNS Server](https://technitium.com/dns/) application that blocks domain
names using block lists — with the same matching rules as the official **Advanced Blocking** app —
but answers every blocked query with a **CNAME** record instead of `NXDOMAIN`, `NODATA` or
`0.0.0.0`.

```
xnxx.com.        30  IN  CNAME  safe.gig.net.id.
safe.gig.net.id.  30  IN  A      157.20.90.90
```

```
Client
  |
  v
Technitium DNS Server
  |
  v
CNAMEBlockListApp
  |
  +-- allow list match ------> normal DNS resolution
  |
  +-- no block list match ---> normal DNS resolution
  |
  +-- block list match ------> NOERROR, CNAME safe.gig.net.id. (+ its address for A/AAAA)
```

Built against the current official sources (`DnsServer` and `TechnitiumLibrary`, v15.4,
commit `d0484b6` / `d4ca600`, 2026-07-11), targeting **.NET 10**. The official
`Apps/AdvancedBlockingApp` is used purely as a reference and is not modified.

---

## Contents

```
CNAMEBlockListApp/
├── src/CNAMEBlockListApp/        app source + shipped dnsApp.config
├── tests/CNAMEBlockListApp.Tests/ 106 automated tests
├── external/                     official Technitium clones (created by build.ps1)
├── build.ps1                     one-shot build, test, package, verify
├── README.md
├── LICENSE                       GNU GPL v3
└── output/
    └── CNAMEBlockListApp.zip     the installable package
```

---

## Build

Requirements: Windows 10/11, **x64** .NET 10 SDK, PowerShell, Git.

```powershell
.\build.ps1
```

The script checks Git, checks that `C:\Program Files\dotnet\dotnet.exe` exists and reports `x64`,
checks for a .NET 10 SDK, clones or updates both Technitium repositories, builds
`TechnitiumLibrary.Net` (which pulls in `TechnitiumLibrary` and `TechnitiumLibrary.IO`), builds the
app, runs the test suite, stages and verifies the package manifest, creates the ZIP, and finally
loads that ZIP the same way the DNS server does to prove it is installable. Any failure prints the
real error and exits non-zero — it never produces a placeholder ZIP.

Useful switches: `-SkipRepoUpdate` (do not `git fetch` the Technitium clones), `-SkipTests`.

**Package path**

```
C:\Users\Arun Nurhuda\CNAMEBlockListApp\output\CNAMEBlockListApp.zip
```

---

## Install

1. Open the Technitium DNS web console.
2. **Apps → Install App → Upload**, pick `output\CNAMEBlockListApp.zip`.
3. Name the app `CNAMEBlockListApp`.
4. Open the app's **Config** button and edit the JSON.

The package contains exactly what the DNS server's loader needs, at the archive root:

| File | Why |
|---|---|
| `CNAMEBlockListApp.deps.json` | `DnsApplicationAssemblyLoadContext` discovers app assemblies by scanning for `*.deps.json` |
| `CNAMEBlockListApp.dll` | the app assembly |
| `TechnitiumLibrary.IO.dll` | the only non-host dependency, same as the official app package |
| `dnsApp.config` | default configuration (preserved on update) |
| `README.md` | app documentation |

`TechnitiumLibrary.Net`, `TechnitiumLibrary` and `DnsServerCore.ApplicationCommon` are deliberately
**not** shipped — they are provided by the host process, exactly as the official apps do it
(`<Private>false</Private>`).

---

## Configuration

Default `dnsApp.config` (comments and trailing commas are accepted):

```json
{
  "enableBlocking": true,
  "blockingAnswerTtl": 30,
  "blockingCNAME": "safe.gig.net.id.",

  "blockListUrls": [
    "https://trustpositif.komdigi.go.id/assets/db/domains_isp"
  ],

  "allowListUrls": [],
  "blocked": [],
  "allowed": []
}
```

Nothing is hard-coded: `blockListUrls` is an ordinary array, so the TrustPositif list can be removed
or joined by any number of other lists.

See [`src/CNAMEBlockListApp/README.md`](src/CNAMEBlockListApp/README.md) for the full property
table, per-group and per-URL overrides, and the `groups` / `networkGroupMap` schema.

### App UI

Technitium's app architecture has **no extension point for a custom configuration UI** — apps ship a
DLL, a `deps.json` and a `dnsApp.config`, and the web console renders a shared JSON editor
(`api/apps/config/get` / `api/apps/config/set`) for every app, including the official Advanced
Blocking app. So rather than inventing an extension point that the server would ignore, the config
surface is made discoverable in the two places the console actually renders:

- **`dnsApp.config` is fully commented** — every field, its default and its meaning are visible right
  in the console's config editor, including a `Blocking CNAME` entry with accepted formats.
- **The app description is live status**, refreshed each time the Apps page loads. For example:

  ```
  Status: blocking is enabled; blocking CNAME: safe.gig.net.id.; resolved block page
  addresses: safe.gig.net.id -> 1 A / 0 AAAA; blocking answer TTL: 30; groups: 1;
  block lists: 1; blocked domains loaded: 9,548,223; allowed domains loaded: 0;
  last block list update: 2026-08-28 06:50:06Z; next block list check: 2026-08-29 06:50:06Z;
  dns server policy: synced 2026-09-15 06:08:22Z (1 allowed zones, 1 blocked zones, 1 bypass networks)
  ```

Enable/disable blocking, the CNAME, block list URLs, allow lists and the refresh interval are all
edited in that config editor; the app validates every value on save and reports the exact reason for
a rejection.

---

## How the CNAME response is generated

`App.ProcessRequestAsync()` is the `IDnsRequestBlockingHandler` entry point the DNS server calls
after every allow check has returned `false`.

1. The immutable config snapshot is read once into a local (`AppConfig`), so a concurrent reload
   cannot change anything mid-request.
2. The client's group is resolved from `localEndPointGroupMap` / `networkGroupMap` (longest prefix
   wins).
3. `Group.IsZoneBlocked()` returns the matched zone and the `UrlEntry` that matched, which carries
   the blocking CNAME target for that list.
4. The answer record is built as
   `new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, blockingAnswerTtl, target.RecordData)`.
   `target.RecordData` is a `DnsCNAMERecordData` built **once** when the config was applied.
5. The response is
   `new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, answer, …)`
   — `RCODE = NOERROR`, no authority section. For `A`/`AAAA` the resolved address of the target is
   appended to the answer, so `ANCOUNT` is 2 or more.

Technitium keeps domain names in relative form in memory (`safe.gig.net.id`) and the wire serializer
appends the root label, which is why `DnsClient.IsDomainNameValid()` rejects a trailing dot. The
configured value is therefore normalized to relative form and re-rendered as `safe.gig.net.id.` in
every log line and report.

| Query type | Answer |
|---|---|
| `A`, `AAAA` | `NOERROR` + `CNAME` + the resolved address of the target |
| `CNAME`, `HTTPS`, `SVCB`, `MX`, `ANY`, … | `NOERROR` + 1 `CNAME` |
| `TXT` | blocking report (or the CNAME if `allowTxtBlockingReport: false`) |
| `SOA` | `SOA` answer for the blocked zone |
| `NS` | `NS` at the zone apex, `SOA` authority below it |
| `DS` | `NOERROR` + `SOA` authority, never a CNAME |

**Address queries carry the block page address.** For `A`/`AAAA` the app resolves the blocking CNAME
target on a background task and appends its records to the answer, so a blocked client reaches the
block page without a second lookup — the behaviour of an AdGuard Home DNS rewrite to a hostname:

```
xnxx.com.          30  IN  CNAME  safe.gig.net.id.
safe.gig.net.id.   30  IN  A      157.20.90.90
```

Resolution never happens on the request path: `CNameTargetResolver` refreshes once at startup and
then every `blockingCNAMEResolveIntervalMinutes`, and the request path only reads a pre-built
immutable array. A failed refresh keeps the last good answer; with no answer ever resolved, the
response falls back to the bare CNAME. Set `"resolveBlockingCNAME": false` for `ANCOUNT = 1`.

**Never NXDOMAIN.** Both response constructions in `App.cs` use `DnsResponseCode.NoError`; the app
has no code path that can emit NXDOMAIN, and a test asserts this across 13 query types and 3 names.
If a client still sees NXDOMAIN for a blocked domain, another blocker answered first — see
*Troubleshooting* in [`src/CNAMEBlockListApp/README.md`](src/CNAMEBlockListApp/README.md).

**Priority among apps.** The app implements `IDnsApplicationPreference` and declares
`appPreference: 10`. `DnsApplicationManager.CompareApps()` sorts blocking handlers ascending and
treats apps without a preference as `100`, so this app answers before the Advanced Blocking app or
any other blocking app. Verified live with both installed and Advanced Blocking set to
`blockAsNxDomain: true`: at preference `10` the answer is `NOERROR` + CNAME from
`source=cname-block-list`; raised to `200` the same query returns `NXDOMAIN` from
`source=advanced-blocking-app`. This does **not** override the server's built-in blocking, which
runs before all apps and must be disabled in Settings → Blocking.

**Loop safety.** The CNAME target (and anything under it) bypasses blocking entirely
(`protectBlockingCNAMETarget`, default `true`), so the block page host always resolves. If that
protection is turned off and the target itself is blocked, the answer builder falls back to
`NOERROR` + `SOA` rather than emitting `safe.gig.net.id CNAME safe.gig.net.id`.

**EDE.** When the client sent EDNS, the response carries
`EDnsExtendedDnsErrorCode.Blocked` (InfoCode 15) with, for example:

```
source=cname-block-list; group=default;
blockListUrl=https://trustpositif.komdigi.go.id/assets/db/domains_isp;
domain=xvideos.com; cname=safe.gig.net.id.
```

---

## How blocklist matching works

Matching is **parent domain** based, ported from the official Advanced Blocking app:

```csharp
while (domain is not null)
{
    if (domains.Contains(domain))
        return true;

    domain = GetParentZone(domain);   // "a.b.example.com" -> "b.example.com" -> "example.com"
}
```

So a single entry `example.com` blocks `example.com`, `www.example.com` and
`foo.bar.example.com`. It is never an exact string comparison. List entries are normalized on load:
whitespace, a leading `*.` and surrounding dots are stripped, IDN names are punycoded, everything is
lower-cased, and IP addresses, `localhost`-style names and syntactically invalid names are dropped.

Supported list formats: hosts files (`0.0.0.0 domain`), plain domain lists, regex lists (one pattern
per line) and Adblock Plus lists (`||domain^` and `@@||domain^`).

## How whitelist priority works

Priority is enforced by the DNS server core, not by the app — which is why it is absolute. In
`DnsServer.ProcessRecursiveQueryAsync()`:

```csharp
isAllowed = await IsAllowedAsync(request, remoteEP, protocol);
if (!isAllowed)
{
    DnsDatagram blockedResponse = await ProcessBlockedQueryAsync(request, remoteEP, protocol);
    if (blockedResponse is not null)
        return blockedResponse;
}
```

`IsAllowedAsync()` runs over **every** installed blocking app first. If any returns `true`,
`ProcessBlockedQueryAsync()` — and therefore this app's `ProcessRequestAsync()` — is never called.
A domain present in both `blocked` and `allowed` resolves normally. Verified live: adding
`"allowed": ["xnxx.com"]` while it is still in the 9.5-million-entry TrustPositif list makes it
resolve to its real addresses.

---

### The DNS server's own Allowed, Blocked and Bypass settings

Built-in blocking must be off for this app's CNAME answers to be reached, and the DNS server only
enforces its **Allowed** zones, **Blocked** zones and **Blocking Bypass List** while built-in
blocking is on (`if (_enableBlocking)` in `DnsServer.IsAllowedAsync()` and
`DnsServer.ProcessBlockedQueryAsync()`). Without help, disabling built-in blocking silently switches
all three off.

Enable `dnsServerPolicySync` with an API token and the app reads them through the web console API
(`api/allowed/export`, `api/blocked/export`, `api/settings/get`) on a background timer and enforces
them itself: bypass clients and allowed zones resolve normally, blocked zones get the CNAME. The
last good copy is cached on disk for restarts, and a failed sync keeps it in force. See
[`src/CNAMEBlockListApp/README.md`](src/CNAMEBlockListApp/README.md#dns-server-allowed-zones-blocked-zones-and-blocking-bypass-list).

## Performance

This is written for an ISP resolver, so the request path does no I/O and no allocation-heavy work:

- Block lists are downloaded and parsed **only** on a background task (`Task.Run` at initialize) and
  by a 60-second timer that checks the configured refresh interval. No DNS request ever triggers an
  HTTP request or a file read.
- Lists live in memory as `HashSet<string>` with an ordinal comparer. A lookup is one hash probe per
  label level — for `a.b.example.com` at most 4 probes.
- Reloading a list builds a whole new `HashSet` and publishes it with a single reference assignment,
  so in-flight lookups keep reading the previous set and never see a partially built one.
- Regex patterns are compiled once (`RegexOptions.Compiled`) at load time; no regex is constructed
  per query.
- The `DnsCNAMERecordData` and the `SOA`/`NS` record data are built once per config and shared.
- List objects are keyed by URL and **reused across config reloads**, so editing the config does not
  re-download or re-parse a 200 MB list. Observed live: the initial load of the TrustPositif list
  took ~68 s (download + parse of 9,552,613 entries); a subsequent config change reloaded in under a
  second.
- `logBlockedQueries` defaults to `false`; normal queries are never logged.

## Thread safety

- The entire running configuration is one immutable `AppConfig` object held in a `volatile` field.
  `InitializeAsync()` builds a complete new instance and publishes it with one assignment, so a
  request sees either the whole old config or the whole new one.
- Every request reads that field once into a local and works from that snapshot.
- `Group`, `UrlEntry` and `CNameTarget` are immutable after construction.
- The only mutable state inside a list object is the parsed zone reference, swapped atomically.
- No locks are taken on the request path.

A test drives 8 concurrent reader tasks against 40 back-to-back config reloads for 5 seconds,
asserting every response stays correct.

## DNSSEC

Blocked answers are **synthesized and unsigned**. This is stated plainly because it cannot be
otherwise for DNS-level blocking:

- A downstream validating resolver, or a client doing its own validation (`DO` set, `CD` clear), for
  a signed domain, will find no `RRSIG` for the synthesized CNAME, treat the answer as bogus and
  typically return SERVFAIL to its own client. This is the same trade-off as Technitium's built-in
  blocking and the Advanced Blocking app.
- The app does **not** set the `AD` bit on blocked responses; it is constructed with
  `authenticData: false`.
- `DS` queries are never answered with a CNAME. A `DS` record lives on the parent side of a
  delegation, and answering a CNAME there would corrupt delegation handling; the app returns
  `NOERROR` with an `SOA` authority record instead. The DNS server core already rewrites a `DS`
  question to `A` before calling `IsAllowedAsync()` for the same reason.
- The EDE `Blocked` InfoCode is the standards-compliant way to tell a validator *why* the answer
  looks the way it does, and it is enabled by default.

No DNSSEC support is claimed for blocked responses.

---

## Tests

```powershell
& "C:\Program Files\dotnet\dotnet.exe" test tests\CNAMEBlockListApp.Tests\CNAMEBlockListApp.Tests.csproj -c Release
```

106 tests: 102 behaviour tests plus 4 package tests (the package tests need
`output\CNAMEBlockListApp.zip`, which `build.ps1` produces before running them).

The eight required cases are `Test01_…` to `Test08_…` in
[`BlockingTests.cs`](tests/CNAMEBlockListApp.Tests/BlockingTests.cs). Test 8 round-trips the response
through `DnsDatagram.WriteTo()` / `DnsDatagram.ReadFrom()` — the real wire format — to prove that
`"safe.gig.net.id"` configured without a trailing dot produces the rooted name `safe.gig.net.id.`

`QueryAsync()` in the test fixture mirrors the DNS server core exactly: `IsAllowedAsync()` first,
`ProcessRequestAsync()` only if it returned `false`, `null` meaning "resolve normally".

The package tests reproduce the server's own loading sequence: scan the extracted folder for
`*.deps.json`, load the matching DLL into a collectible `AssemblyLoadContext` backed by an
`AssemblyDependencyResolver` that falls back to the host for shared assemblies, enumerate
`ExportedTypes` for `IDnsApplication`, `Activator.CreateInstance`, then initialize and query it.

---

## Manual testing

After installing the app, from PowerShell:

```powershell
Resolve-DnsName xnxx.com -Type A -Server 127.0.0.1
```

```powershell
Resolve-DnsName xnxx.com -Type AAAA -Server 127.0.0.1
```

```powershell
Resolve-DnsName xnxx.com -Type CNAME -Server 127.0.0.1
```

Expected in each case:

```
Name      Type TTL NameHost
----      ---- --- --------
xnxx.com CNAME  30 safe.gig.net.id
```

A subdomain must behave the same:

```powershell
Resolve-DnsName www.xnxx.com -Type A -Server 127.0.0.1
```

A domain that is not blocked must resolve normally:

```powershell
Resolve-DnsName google.com -Server 127.0.0.1
```

The blocking CNAME target itself must always resolve:

```powershell
Resolve-DnsName safe.gig.net.id -Server 127.0.0.1
```

To read the blocking reason for a domain:

```powershell
Resolve-DnsName xnxx.com -Type TXT -Server 127.0.0.1
```

> Note: names under RFC 6761 special-use TLDs (`.test`, `.invalid`, `.localhost`, …) are answered by
> the DNS server's own built-in authoritative zones before any blocking app runs, so do not use them
> for manual blocking tests.

---

## License

GNU General Public License v3 or later — see [LICENSE](LICENSE). The blocklist loading, parsing and
parent-domain matching logic is derived from the Technitium DNS Server Advanced Blocking app,
Copyright (C) 2026 Shreyas Zare, which is GPL-3.0-or-later.
