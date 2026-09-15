# CNAME Block List App

Blocks domain names using block lists, using the same matching rules as the official Technitium
**Advanced Blocking** app, but answers every blocked query with a **CNAME** record pointing at a
configurable hostname instead of `NXDOMAIN`, `NODATA` or `0.0.0.0`.

```
xnxx.com.        30  IN  CNAME  safe.gig.net.id.
www.xnxx.com.    30  IN  CNAME  safe.gig.net.id.
```

> Keep the DNS server's built-in blocking (**Settings → Blocking → Enable Blocking**) **off**: it runs
> before every app and would answer first. The web console's **Allowed** zones, **Blocked** zones and
> **Blocking Bypass List** stop working when it is off, unless you enable
> [`dnsServerPolicySync`](#dns-server-allowed-zones-blocked-zones-and-blocking-bypass-list).

## How a blocked answer is built

| Query type | Blocked answer |
|---|---|
| `A`, `AAAA` | `NOERROR`, the `CNAME` **plus the resolved address of the target** (see below) |
| `CNAME`, `HTTPS`, `SVCB`, `MX`, `ANY`, … | `NOERROR`, one `CNAME` record at the queried name |
| `TXT` | Diagnostic blocking report (set `allowTxtBlockingReport: false` to get the CNAME instead) |
| `SOA` | `SOA` answer for the blocked zone |
| `NS` | `NS` answer at the blocked zone apex, `SOA` authority below it |
| `DS` | `NOERROR` + `SOA` authority, never a CNAME (a CNAME here breaks DNSSEC delegation) |

The response always has `RCODE = NOERROR`. It never returns NXDOMAIN.

## Address queries carry the block page address

For `A` and `AAAA` the app resolves the blocking CNAME target and returns its address in the **same**
answer, so the client reaches the block page without a second lookup — the same behaviour as an
AdGuard Home DNS rewrite pointing at a hostname:

```
;; ANSWER SECTION:
xnxx.com.          30  IN  CNAME  safe.gig.net.id.
safe.gig.net.id.   30  IN  A      157.20.90.90
```

- Resolution runs **only** on a background task: once at startup, then every
  `blockingCNAMEResolveIntervalMinutes`. A DNS request never triggers a lookup — it reads a
  pre-built, immutable record array.
- If the target itself resolves through a CNAME, the whole chain is returned, so the answer stays
  valid.
- Appended records use `blockingAnswerTtl`, not the upstream TTL, so the answer is stable.
- If the target cannot be resolved, the last good answer is kept; if there has never been one, the
  answer falls back to the bare CNAME. It never becomes NXDOMAIN or an empty answer.
- Set `"resolveBlockingCNAME": false` to go back to a bare `CNAME` with `ANCOUNT = 1`.

## Configuration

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

| Property | Default | Meaning |
|---|---|---|
| `enableBlocking` | `true` | Master switch. |
| `appPreference` | `10` | Order among blocking apps, ascending. Apps without a declared preference count as `100`. |
| `blockingAnswerTtl` | `30` | TTL of the blocked answer, in seconds. |
| `blockingCNAME` | `safe.gig.net.id.` | Target hostname. Accepted with or without a trailing dot. |
| `resolveBlockingCNAME` | `true` | Return the target's address alongside the CNAME for `A`/`AAAA`. |
| `blockingCNAMEResolveIntervalMinutes` | `5` | How often the target is re-resolved in the background. |
| `protectBlockingCNAMETarget` | `true` | Never block the CNAME target itself. |
| `allowTxtBlockingReport` | `true` | Answer `TXT` queries with a blocking report. |
| `allowExtendedDnsError` | `true` | Attach EDE InfoCode 15 (Blocked) to blocked responses. |
| `setRecursionAvailable` | `false` | Set the RA flag on blocked responses. See below. |
| `dnsServerPolicySync` | disabled | Enforce the web console's Allowed zones, Blocked zones and Blocking Bypass List. See below. |
| `logBlockedQueries` | `false` | Log every blocked query. Very noisy on a busy resolver. |
| `blockListUrlUpdateIntervalHours` / `Minutes` | `24` / `0` | How often list URLs are checked. |
| `blockListUrlRetryIntervalMinutes` | `15` | Retry delay after a failed download. |
| `blockListUrls` | `[]` | Hosts file or plain domain lists. |
| `allowListUrls` | `[]` | Allow lists. An allow match always wins. |
| `blocked` / `allowed` | `[]` | Inline domains. Subdomains match too. |
| `blockedRegex` / `allowedRegex` | `[]` | Inline regex patterns. |
| `regexBlockListUrls` / `regexAllowListUrls` | `[]` | Regex pattern lists. |
| `adblockListUrls` | `[]` | Adblock Plus syntax lists. |
| `networkGroupMap` / `localEndPointGroupMap` | see below | Map clients to groups. |
| `groups` | – | Optional per-group lists. |

### Blocking CNAME normalization

The configured value is trimmed, IDN-converted to ASCII, lower cased and stripped of its trailing
dot, because Technitium stores names in relative form internally and adds the root label when the
record is serialized. All of these produce the same wire answer `safe.gig.net.id.`:

```
"safe.gig.net.id."     "safe.gig.net.id"     "  SAFE.Gig.NET.ID.  "     "safe.gig.net.id.."
```

Values that are not a valid DNS hostname (empty, `.`, `safe..gig.net.id`, `*.gig.net.id`, an IP address,
a label with illegal characters) are rejected when the config is saved, with the reason in the log.

### Per URL and per group overrides

```json
{
  "blockingCNAME": "safe.gig.net.id.",
  "networkGroupMap": {
    "192.168.10.0/24": "kids",
    "0.0.0.0/0": "everyone else",
    "[::]/0": "everyone else"
  },
  "groups": [
    {
      "name": "everyone else",
      "blockListUrls": [
        "https://trustpositif.komdigi.go.id/assets/db/domains_isp",
        { "url": "https://example.com/adult.txt", "blockingCNAME": "adult-block.gig.net.id." }
      ]
    },
    {
      "name": "kids",
      "blockingCNAME": "kids-block.gig.net.id.",
      "blockListUrls": [ "https://example.com/kids.txt" ]
    }
  ]
}
```

When `groups` is omitted, the root level lists form a single implicit group applied to every client.
When `networkGroupMap` is omitted and there is exactly one group, that group applies to every client.

## Matching rules

Matching is **parent domain** based, not exact string comparison. A block list entry for
`example.com` blocks `example.com`, `www.example.com` and `foo.bar.example.com`. A leading `*.` in a
list entry is stripped since it is redundant.

Evaluation order, enforced by the DNS server core:

```
Query
 └─ allow list match?  ── yes ─> normal DNS resolution
     └─ no
         └─ block list match? ── no ─> normal DNS resolution
             └─ yes ─> CNAME <blockingCNAME>
```

The allow list always wins: the DNS server calls `IsAllowedAsync()` on every blocking app first, and
only calls `ProcessRequestAsync()` when no app allowed the name.

### The RA flag on blocked responses

By default a blocked response has `RA = 0`, so `dig` prints:

```
;; flags: qr rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
;; WARNING: recursion requested but not available
```

This matches the DNS server exactly: its own built-in blocked response
(`DnsServer.ProcessBlockedQueryAsync()`) and the official Advanced Blocking app both pass
`recursionAvailable: false`. The DNS server does not hand `isRecursionAllowed` to a blocking app, and
a blocked response can also be produced on the conditional forwarder path
(`DnsServer.ProcessAuthoritativeQueryAsync()` → `FWD`) where recursion was never checked, so an app
cannot always derive the correct value.

The warning is cosmetic for ordinary stub resolvers, which ignore RA. On a recursive resolver where
every client queries recursively, set `"setRecursionAvailable": true` so blocked answers carry the
same RA flag as normal answers — worth doing if any client or CPE might treat `RA = 0` as "this
server does not recurse" and fall back to an unfiltered secondary resolver.

## Troubleshooting: a blocked domain returns NXDOMAIN

This app never returns NXDOMAIN — every response it builds uses `DnsResponseCode.NoError`. If a
client sees NXDOMAIN for a blocked name, something else answered first. Ask the server who did:

```powershell
Resolve-DnsName xnxx.com -Type TXT -Server 127.0.0.1
```

or read the `source=` field of the Extended DNS Error in the DNS Client tool of the web console:

| `source=` | Who answered | Fix |
|---|---|---|
| `block-list-zone` | the DNS server's **built-in** Block List Zone | Settings → Blocking → uncheck **Enable Blocking**, and clear **Allow / Block List URLs** |
| `blocked-zone` | the DNS server's **built-in** Blocked Zone | Zones → Blocked: remove the entry, or disable built-in blocking |
| `advanced-blocking-app` | the Advanced Blocking app, likely with `blockAsNxDomain: true` | keep this app's `appPreference` below that app's (default `10` already is) |
| `cname-block-list` | this app | working as intended |

**Built-in blocking always wins over every app.** In `DnsServer.ProcessBlockedQueryAsync()` the
Blocked Zone and Block List Zone are queried first and returned immediately; the app blocking
handlers only run when neither matched. No app setting can change that — it has to be turned off in
Settings.

**Among apps**, order is decided by `IDnsApplicationPreference`, sorted ascending, with apps that do
not implement it treated as `100`. This app declares `appPreference: 10`, so it answers before the
Advanced Blocking app and any similar app. Raising it above `100` hands priority back to them.

## DNSSEC

A blocked answer is **synthesized**, so it is not signed and cannot validate against the real
domain's chain of trust:

- A validating downstream resolver or client (`DO` bit set, `CD` clear) that requires DNSSEC for the
  queried domain will treat the synthesized CNAME as bogus and return SERVFAIL to its client.
- Non-validating clients, and clients behind this resolver that do not perform their own validation,
  see the CNAME normally.
- `DS` queries are never answered with a CNAME, so delegation handling for domains that are not
  blocked is unaffected.
- The app does not set the `AD` bit on blocked responses.

This is inherent to DNS-level blocking and applies equally to the built-in blocking and to the
Advanced Blocking app.

## Performance

- Block lists are downloaded and parsed on a background thread only, never on the DNS request path.
- Parsed lists live in memory as `HashSet<string>` and are replaced by an atomic reference swap on
  refresh, so lookups stay lock free while a refresh runs.
- A lookup walks at most one parent label per iteration and does a hash lookup per level.
- Regex patterns are compiled once at load time.
- The blocking `CNAME` record data is built once when the config is applied and shared by every
  response.
- The whole running configuration is one immutable object swapped atomically, so a config reload can
  never be observed half applied.

## Block list refresh schedule

| Property | Default | Meaning |
|---|---|---|
| `blockListUrlUpdateIntervalHours` / `Minutes` | `24` / `0` | How often each list URL is checked for a new version. |
| `blockListUrlRetryIntervalMinutes` | `15` | How soon a check is retried after a download actually failed. |

A check is a conditional `GET` carrying `If-Modified-Since` from the cached file, so an unchanged
list costs one small round trip and no re-parse. A refresh is decided per list URL, on the
background timer only.

Three outcomes are tracked separately, which matters for a large upstream list:

| Outcome | Effect |
|---|---|
| `200 OK` | file replaced, list re-parsed, new set swapped in atomically, `last block list update` moves |
| `304 Not Modified` | nothing re-parsed; **the interval is reset**, the next check is a full interval away |
| failure (origin down, network error, non-200) | previous list stays in use; the next check is retried after `blockListUrlRetryIntervalMinutes` |

Treating "not modified" and "failed" as the same thing is what makes the official Advanced Blocking
app re-check the origin every 60 seconds once a list stops changing, because its timestamp only
advances on an actual download. This app schedules the next check explicitly instead, so the
configured interval is honoured whether or not the content changed.

The web console status line shows both, so the schedule is visible:

```
last block list update: 2026-08-28 06:50:06Z; next block list check: 2026-08-29 06:50:06Z
```

To force an immediate refresh, open the app's **Config** and click **Save** without changes: that
re-initializes the app, which re-checks every list.

## DNS server Allowed zones, Blocked zones and Blocking Bypass List

The DNS server enforces its own **Allowed** zones, **Blocked** zones and **Blocking Bypass List**
only while **Settings → Blocking → Enable Blocking** is on — all three checks sit inside
`if (_enableBlocking)` in `DnsServer.IsAllowedAsync()` and `DnsServer.ProcessBlockedQueryAsync()`.
But built-in blocking has to be **off** for this app, because it runs before every app and would
answer NXDOMAIN / NODATA first. Turning it off therefore silently disables all three.

`dnsServerPolicySync` fixes that: the app reads the three lists from the web console API in the
background and enforces them itself. Keep managing them in the web console exactly as before.

```json
"dnsServerPolicySync": {
  "enabled": true,
  "webServiceUrl": "http://127.0.0.1:5380/",
  "apiToken": "<token>",
  "syncIntervalSeconds": 60
}
```

| Web console setting | Effect with sync enabled |
|---|---|
| Blocking Bypass List (client IP / network) | that client is never blocked, by any list |
| Allowed zone | the zone and everything below it resolves normally, overriding every block list |
| Blocked zone | the zone and everything below it is answered with the **CNAME** (and address), never NXDOMAIN |

Priority is the same as the DNS server's: bypass and allowed win over blocked. A client in an app
group with `enableBlocking: false` is not blocked by Blocked zones either. The blocking CNAME target
is never blocked, even if a Blocked zone covers it.

### API token

Web console → **Administration → Sessions → Create Token**. The app only reads, so a dedicated user
with **View** permission on **Allowed**, **Blocked** and **Settings** is enough:

| Endpoint | Permission | Used for |
|---|---|---|
| `api/allowed/export` | Allowed: View | Allowed zones |
| `api/blocked/export` | Blocked: View | Blocked zones |
| `api/settings/get` | Settings: View | `blockingBypassList` |

Set `syncAllowedZones`, `syncBlockedZones` or `syncBlockingBypassList` to `false` to skip an
endpoint and drop that permission.

### Behaviour

- Syncing runs on a background timer; a DNS request only reads an immutable in-memory snapshot.
- The last good snapshot is written to `dns-server-policy.json` in the app folder and loaded at
  startup, so bypass and allowed entries apply immediately after a restart, before the web console
  has answered.
- A failed sync (web console down, bad token) keeps the previous snapshot in force. A bad token is
  detected even though the export endpoints answer it with HTTP 200 and a JSON error body, so it can
  never be mistaken for an empty list.
- Failures are logged once, not every interval, and recovery is logged.
- The app description in the web console shows the sync state, for example
  `dns server policy: synced 2026-09-15 06:00:00Z (1 allowed zones, 1 blocked zones, 1 bypass networks)`.
