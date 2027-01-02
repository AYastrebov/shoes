---
title: "Clash Controller"
description: shoes clash controller configuration.
---

The CLI can expose a documented subset of the Clash API. The controller is
disabled unless a listener is configured. It does not change existing groups'
round-robin behavior.

```yaml
- clash_api_address: "0.0.0.0:9090"
  secret: "replace-with-a-strong-secret"
  cors_origins: ["https://dashboard.example.com"]

- clash_api_path: "/run/shoes/clash.sock"
  secret: "replace-with-a-local-secret"

- cache_file_path: "./cache.db"
```

`clash_api_address` accepts one address or a list, using the ordinary server
address syntax. Use either `clash_api_address` or `clash_api_path` per entry.
Multiple entries share selectors, connections, counters, and resource budgets;
they are not separate tenants. Each has its own secret and browser origins.
Listener definitions and `cache_file_path` require a restart to change.

Every listener requires a nonempty secret. HTTP uses `Authorization: Bearer
<secret>`; supported WebSocket upgrades also accept `?token=`. Browser origins
must exactly match `cors_origins`, unless `cors_origins: ["*"]` explicitly allows
any origin, including opaque (`null`) origins. This applies to HTTP and WebSocket
requests and does not disable authentication. Prefer exact origins when possible.
With `*`, any website can attempt authenticated requests; use a long random secret.
The default empty list permits authenticated clients without an Origin header
but rejects requests carrying one. Only a standalone `*` acts as a wildcard;
literal `null` entries are not accepted. Optional `allow_private_network: true`
enables private-network preflight responses for allowed origins, not mixed-content
bypass. Protect TCP with a firewall and external TLS termination. Unix sockets
require an absolute path in an existing owner-only directory and are created
with mode `0600`. Browsers need an HTTP reverse proxy to use a Unix socket.

Opt into manual selection explicitly:

```yaml
- client_group: outbound
  type: selector
  default: east
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

Rules continue to use `client_chain: outbound`. A selector chooses an immediate
named member or referenced group; inline clients, pool wrappers, and multi-hop
members require `name`. See [whole-path groups](/routing/groups/#client-group) for naming,
`Relay` nodes, and alternatives with different hop counts.
The group discriminant is `type`: `round-robin` (the default), `selector`,
`url-test`, or [`fallback`](#fallback-groups). The removed `strategy` field and unknown types are errors.
Round-robin weights immediate alternatives rather than flattened leaves;
duplicate membership and existing UDP filtering are preserved. A selected
branch without UDP support fails new UDP flows instead of silently falling back.
Selection changes affect new flows only; existing streams, UDP destinations,
DNS connections, and WireGuard associations remain pinned until reopened.
Optional client and server/TUN `name` fields provide stable dashboard identities.
Generated anonymous names are stable only for unchanged definition sites.
Unnamed inline clients appear as `client-N-M` catalog identities, except direct
clients with neither `address` nor `bind_interface`, which appear as `DIRECT`. Set
`name` on each client for readable labels; naming its enclosing chain does not
rename its constituent clients.

Connection `chains` lists selected clients in reverse hop order (last hop first),
with their enclosing groups following them. A group enclosing several hops is
reported once after those hops; independently repeated group references remain
repeated. This is a selection trace, not a list of network connections. An initial
`DIRECT` stage followed by a proxy opens the connection to that proxy, not to the
final destination.

Automatic selection does not require a controller listener or a cache file:
see the [URL-test example](/examples/url_test/) for a complete file.

```yaml
- client_group: fastest
  type: url-test
  url: "https://probe.example.com/generate_204"
  interval: 300       # seconds, 1..86400
  timeout: 5000       # milliseconds, 1..60000, no longer than interval
  tolerance: 50       # milliseconds, 0..65535
  lazy: true
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

Only `url` is required for `url-test`; the values above are the other defaults.
Literal URL addresses denied by probe policy (including loopback, link-local,
multicast, unspecified, and synthetic benchmark addresses) are configuration errors.
Locally resolved hostnames are subject to the same destination policy at probe time.
Literal URLs overlapping configured or retained fake-IP ranges are also rejected.
`default` is selector-only and `tolerance` is url-test-only. `url`, `interval`,
`timeout`, and `lazy` apply to `url-test` and `fallback`. Members must be nonempty and distinct; references to nested
groups are supported. Explicit names are recommended for automatic inline members.

Selection uses the fastest fresh healthy result for the configured URL, among
members eligible for that hop and transport. A healthy incumbent stays selected
unless another member improves its delay by more than `tolerance`. TCP and UDP
have separate incumbents; an automatic group can choose a UDP-capable alternative
even when its fastest TCP member does not support UDP. Nested manual selectors
still restrict eligibility, and intermediate chain hops only need TCP support.
Changing selection affects new connections, not established streams or associations.

There is one initial check after activation, including for lazy groups. Thereafter
`lazy: true` normally checks only groups used by new forwarding connections during
the last interval. Every effective manual selector change also makes all URL-test
groups due for a check, including idle lazy groups unrelated to that selector.
An active round finishes before the new check starts.
Probes, dashboard reads, and WireGuard carrier maintenance never count as use.
New outbound connections through a WireGuard endpoint wake its carrier groups,
including nested carriers, without changing their existing associations. Inbound-only
endpoints and long-lived flows need `lazy: false` for continuous checks. `lazy: false` checks idle
groups too. Samples older than `2 * interval + timeout` are stale and cannot win
on delay. Without fresh healthy results (startup, all dead, stale, or locally
unavailable probes), retain the eligible incumbent, or choose the first eligible
member in configuration order. This is best-effort routing, not fail-closed routing.

Unambiguous remote connection errors request a rate-limited recheck (at most once
per second); they do not mark the configured URL dead based on a different user
destination. Local overload and unsupported operations do not penalize health.
HTTP/2 adapters preserve matching transport-error causes for this classification.
This is best effort when a protocol replaces a failure with a generic cancellation:
for example, XHTTP upload cancellation can lose the original cause and count as a
remote failure.
User payloads are never retried across candidates. Probes use HTTP HEAD and accept
any HTTP response status, without redirects; HTTPS certificates are verified.
Checks use the generation's guarded system probe resolver and each member's
declared chain, not a caller's surrounding route or DNS bootstrap.
Background results update only the group performing the check. API probes with
the same normalized URL and wildcard/default expected status also update matching
groups. Other URLs and explicit status expectations cannot overwrite selection
samples. Nested automatic groups use their shared group state.

Periodic and API probes share a 16-probe limit. Each automatic member check gets
its full timeout after admission; waiting for capacity does not consume that
timeout or change health. An admitted check that times out records a failure.
Due groups start in catalog order, and each round checks members in configuration
order. Rounds have no overall deadline and can exceed the configured interval
under load. Under sustained saturation, reduce group size or adjust
timeouts/intervals, or expect unprobed/stale members. Scheduling has one-second
granularity and does not overlap rounds within a group; other groups can run while
a slow round is in flight. Activation/reload cancels old work and rejects obsolete
results; an interrupted round is immediately eligible when its generation resumes.
New committed generations start with unprobed health.

API probes of a node or a group have a request-wide deadline, including queue time.
A node probe that finds all 16 slots taken waits for one and returns 504 if none frees up.
Expiry after queued admission is inconclusive and preserves prior health.
API batches prioritize members with no full-budget API attempt, then the oldest
such attempts; automatic rounds do not track or use these priorities.
Long automatic rounds can keep capacity busy across multiple member timeouts,
causing API probes to time out.

The controller reports `type: URLTest`, group TCP `now`, optional `udpNow`,
`testUrl`, and selected-member `health` (`unprobed`, `healthy`, `dead`, or `stale`).
Its `alive` is true only for fresh healthy results. Manual selection PUTs for
automatic groups are rejected; automatic choices are neither pinned nor persisted.
Leaf histories remain bounded to ten samples per URL and eight URLs. Automatic
selection retains its configured-URL samples independently of API eviction.
API full-budget attempt timestamps for configured URLs also survive eviction;
other attempt URLs are capped at eight per member for each of filtered and
unfiltered probes.
All occurrences of a URL-test group share its samples and TCP/UDP incumbents.
There are no route contexts, per-occurrence probe rounds, or contextual samplers.
Forwarding and dashboard selection consult the same group state, subject to each
caller's transport eligibility. Dashboard reads do not change forwarding incumbents.
Any effective manual selector change clears all
URL-test samples and incumbents and fences in-flight results, even for unrelated
groups. Selecting the same effective choice preserves samples. Groups become due
again, after any active round finishes; no selector dependency graph is maintained.
Surrounding route choices do not create additional health identities. Complete
chains declared as members are probed end to end. External caller prefixes and
suffixes are not tested. URL-test groups are not supported by FFI.
Probe connectors have separate round-robin counters, so probes never advance
forwarding counters.

### Fallback groups

A `fallback` group sends new connections through the first member, in configuration
order, that passes its checks. When a better-ranked member passes again, new
connections return to it. Delay does not matter. `direct` can be a member, for
example as a last resort. See the [fallback example](/examples/fallback/) for a
complete file.

```yaml
- client_group: with-backup
  type: fallback
  url: "https://probe.example.com/generate_204"
  interval: 300       # seconds, 1..86400
  timeout: 5000       # milliseconds, 1..60000, no longer than interval
  lazy: true
  close_on_failure: false
  client_chains:
    - chain:
        - name: primary
          address: "primary.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: backup
          address: "backup.example.com:1080"
          protocol: {type: socks}
    - chain: [direct]
```

Only `url` is required; the values above are the other defaults. `tolerance` is an
error. Checks, `lazy`, rechecks after connection errors, limits, UDP eligibility, and
API reporting work as described above for `url-test`, with `type: Fallback` in the
controller. Only the choice differs:

- A member is healthy if its latest check succeeded, however old that check is.
  Results still expire for the reported `health`, but not for the choice. Otherwise
  the check that wakes an idle group would send connections to whichever member
  answers first.
- A member that has not been checked yet is passed over as soon as another one is
  healthy. Until the first result arrives, new connections use the first eligible member.
- When every member is down, new connections keep using the last chosen one, or
  the first eligible one if none was chosen. The group never blocks traffic by itself
  and never adds `direct` on its own.

Expect failover within about `interval + timeout`, or `timeout` plus a second when
a connection through the group fails first. Open connections stay on the member they
started on, both after a failure and after the preferred member returns, unless
`close_on_failure` is set. An HTTP check does not show that UDP works.

#### Closing connections of a failed member

With `close_on_failure: true`, once a member's check has failed and another member
works, the TCP connections and UDP flows that go through the failed member by way
of this group are closed, so applications reconnect instead of waiting on a dead
path. A connection still being set up through it fails. This covers the member in
use and also one the group already left by returning to a better one. A return by
itself closes nothing. While no member works nothing is closed; connections on the
failed members close when one works again.

- Connections that reach the same member through another group or rule stay open.
  This includes a `fallback` group without the option.
- With nested groups and multi-hop paths, a connection belongs to each
  `fallback` group with the option that chose part of its path, and any of them can close it.
- A reload keeps watching open connections by group and member name. Connections
  stay open if their group or member is gone, or the group no longer has the option.
- A `lazy` group keeps checking while it has such connections open.

The option is accepted only on `fallback` groups. It differs from sing-box's
`interrupt_exist_connections`, which also closes connections when the group
switches between working members.

## Persistence

Only one `cache_file_path` is allowed across all input files. Its absence disables
persistence; relative paths resolve against the process working directory.
The file is shoes-specific versioned JSON, not a sing-box/Mihomo database. Parent
directories must exist, and Unix cache/lock files must be private. Explicit API
choices take precedence over `default`, then the first member. Startup/reload
never save defaults or rewrite YAML. Every accepted selection PUT saves before
publishing the new choice. Failed saves leave routing unchanged. An error after
atomic replacement can leave an unacknowledged choice on disk; logs report this
durability uncertainty. Saved entries for removed groups are retained. Both reads
and writes are limited to 1 MiB; remove obsolete entries only while shoes is stopped.

## Reload status

`GET /configs` has a shoes-specific `shoesReload` object. It tells a program that
rewrites the configuration and sends SIGHUP whether those exact files took effect.
It uses the same authentication as the other endpoints.

```json
{
  "generation": 1,
  "configSha256": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
  "attempts": 1,
  "last": {
    "applied": false,
    "configSha256": ["60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752"],
    "error": {"stage": "prepare", "kind": "invalid_input"}
  }
}
```

| Field | Meaning |
| --- | --- |
| `generation` | Number of the accepted configuration, as in the `shoesGeneration` of connections. It grows with each accepted reload but can skip numbers. |
| `configSha256` | SHA-256 of each command-line configuration file of that generation, in order, as `sha256sum` prints it. Referenced files such as certificates and rule lists are not included. |
| `attempts` | Reload attempts finished since the process started, accepted or refused. |
| `last` | The latest finished attempt, or `null` before the first. |
| `last.applied` | `false` when the attempt was refused. |
| `last.configSha256` | What that attempt read, or `null` when the files could not be read. |
| `last.error` | `null`, or where the attempt stopped and the kind of failure. |

`stage` is `read`, `parse`, `prepare` (validation and setup while the old
configuration still serves) or `activate` (the new one failed to start and the old
one was restored). `kind` is `invalid_input`, `invalid_data`, `not_found`,
`permission_denied`, `already_exists`, `address_in_use`,
`address_not_available`, `timed_out`, `unsupported` or `other`. Error messages can
quote configuration values, so only the log has them.

shoes stores the status before it prints the line that ends an attempt, so a
program that reads shoes' output does not need to poll. It sends SIGHUP, waits for
one of these lines, then reads `GET /configs` once:

| Line | Output | Meaning |
| --- | --- | --- |
| `Servers ready` | stdout | Applied. |
| `Reload rejected; current servers retained: <error>` | stderr | Refused before the running servers were touched. |
| `Reload rejected; previous servers restored: <error>` | stderr | The new servers failed to start and the old ones were restored. |
| `Reload rejected; workers unavailable, recovery continues: <error>` | stderr | Refused during network recovery. |
| `Reload rejected; recovery will retry previous configuration: <error>` | stderr | The new servers failed to start during network recovery. |
| `Reload deferred until network recovery: <error>` | stderr | Not finished: `attempts` has not grown. The same reload runs again and ends with one of the lines above. |

The line says that an attempt ended, not which files it read, so compare hashes.
Either `configSha256` holds the file's hash (applied) or `last.configSha256` does
with `applied: false` (refused). Another hash is an attempt that read an older
file: wait for the next line. Signals arriving during a reload are merged into one
following attempt, so a file replaced before it was read is never reported; wait
only for the newest one. A SIGHUP for unchanged files is a new attempt like any
other.

The status changes only when an attempt is over, so it never names a candidate that
can still be rolled back; `/proxies` can show one briefly during activation.
Automatic reloads, from file changes or rule updates, count too. A reload deferred
by [network recovery](/config/tun/#managed-linux-desktop-capture) is counted when it
completes. A process that exits, for example after a failed rollback, reports
nothing.

## Rule-set address ranges

shoes downloads rule lists itself, so a program that routes addresses into a TUN
with static routes cannot read them from a file. Two shoes-specific endpoints
report the destination addresses of each rule set in use: a source that a routing
rule refers to, local or remote. Addresses written directly into a rule
(`ip_cidr`, `masks`) are not rule sets and are not listed. Both endpoints use the
same authentication as the others.

`GET /shoes/rule-sets` returns every set with its ranges:

```json
{
  "revision": "5f0c2a9d0f1c4e0b8a7d6c5b4a392817",
  "ruleSets": [
    {
      "name": "ads",
      "revision": "0b7d1f3a9c2e4856a1d0e9f8c7b6a594",
      "omitted": 2,
      "ipv4": ["10.0.0.0/24", "203.0.113.7/32"],
      "ipv6": ["2001:db8::/32"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `name` | The source's [name](/routing/remote-sources/#names-in-logs): its `name`, or else `scheme://host[:port]/...#<8 hex>` for a remote source, or else its absolute path. |
| `code`, `attributes` | Present for DAT sources that select them, in lower case. One file can appear once per selection, so match on `name`, `code` and `attributes`. |
| `revision` (of a set) | Changes when its `ipv4`, `ipv6` or `omitted` change. |
| `revision` (top) | Changes when any set's revision, or the list of sets, changes. |
| `ipv4`, `ipv6` | The set's destination addresses, merged into the fewest prefixes. A single address is `/32` or `/128`. |
| `omitted` | Entries left out because they are not a destination address alone: each domain, suffix, keyword, regular expression, port range and source range, and each rule that combines conditions (such as an address with a port) or inverts one, counted once. |

The ranges are what the set holds, whatever the rule that uses it does with them:
a `not`, a port or a rule order around the set is not applied.

`GET /shoes/rule-sets/changes` is a WebSocket, or without an upgrade a stream of
one JSON object per line, like `/traffic`. It sends the current list as soon as it
is opened, and again every time the top `revision` changes: after a refresh that
changed a list, or a reload. Each message has no ranges:

```json
{"revision":"5f0c2a9d0f1c4e0b8a7d6c5b4a392817","ruleSets":[{"name":"ads","revision":"0b7d1f3a9c2e4856a1d0e9f8c7b6a594"}]}
```

To follow the lists, open the stream and, for each message whose `revision` differs
from that of the last `GET` answer, read `GET /shoes/rule-sets` again. A change
cannot fall between reading and subscribing: the first message states the current
revision. Messages report the latest state, so several quick changes can arrive as
one. After a lost connection or a restart of shoes, open the stream again.
Revisions depend only on content and survive restarts. A rejected reload changes
nothing. The stream counts toward the limit of 16 subscriptions.

No ranges are stored for these endpoints; they are read from the loaded rules on
each request. A response is limited to 32 MiB.

## Health

`GET /shoes/health` tells when something fails that the configuration cannot show:
DNS servers that do not answer, and a downloaded rule list that could not be saved.
It is a WebSocket, or without an upgrade a stream of one JSON object per line, like
`/traffic`, with the same authentication. It sends the current state as soon as it
is opened, then one message per transition. Nothing is sent while nothing changes:

```json
{"dns":[],"ruleCache":[]}
{"dns":[{"name":"main","error":"timed_out"}],"ruleCache":[]}
{"dns":[],"ruleCache":[]}
```

| Field | Meaning |
| --- | --- |
| `dns` | The [DNS groups](/dns/configuration/) none of whose servers answers, by `dns_group` name. Servers written into a server or TUN entry form a group named `__inline_dns_<n>`. |
| `ruleCache` | The remote rule sets whose current content is in memory but not in `rule_cache_dir`, by their [name](/routing/remote-sources/#names-in-logs). |
| `error` | The kind of the first failure: a `kind` of [reload errors](#reload-status), `connection_refused`, `connection_lost`, `network_unreachable`, `host_unreachable`, `storage_full` or `read_only_filesystem`. Messages can quote URLs, so only the log has them. |

The state follows from the queries that shoes makes anyway; it sends none of its
own, so an idle group keeps its last state:

- A group fails when a query got no answer from any of its servers within their
  timeouts, and no other query was answered since it started.
- It works again at the first answer. Any DNS response is one, including NXDOMAIN
  and SERVFAIL, which say something about a name; an answer from the cache is not.
- A query that ended before those timeouts because it was dropped or had a shorter
  deadline, or that hit a limit of shoes, counts as neither.
- Lookups through `system` cannot be told apart from a missing name when they fail,
  so they never report a failure. Groups without `dns_servers` are not watched.

Saving is retried after every download, changed or not. A reload keeps both states.
Messages report the latest state, so several quick changes can arrive as one. After
a lost connection or a restart of shoes, open the stream again. It counts toward the
limit of 16 subscriptions.

## API behavior

Supported endpoints: `/version`, read-only `/configs`, `/proxies`, `/group`,
selector PUTs, node/group `/delay`, read-only `/rules`, `/connections` snapshots
and DELETE cancellation, plus WebSocket/NDJSON `/traffic`, `/memory`, and `/logs`.
Provider collections return `{"providers":{}}`. Traffic counters measure outbound
application payload, not headers, padding, or retransmissions. Probes, internal
DNS/carrier traffic, and unauthenticated camouflage/fallback forwarding are excluded;
synthetic fake-DNS answers and ICMP are not represented as connections.
Connection speeds are derived by the dashboard from successive byte counters.
Process/GeoIP data is not fabricated.

A connection's `rule` names the rule that matched and where it sends traffic, such as
`{"domain_suffix":["example.com"]} => outbound`. It equals the `type` of that rule in
`/rules`, as `rulePayload` equals its `payload`, which adds the inbound, its scope and
the complete condition (up to 4 KiB). To stay short, `rule` keeps the first three
values of a longer list and at most 256 bytes of the condition, so rules that differ
only beyond that share a name.

`metadata.host` is the requested or fake-IP hostname. A connection made to a bare
address shows its sniffed name there instead, when inspection found one; `sniffHost`
always holds the sniffed name, and `destinationIP` the address.

Optional `connection_notes: true` on a Clash API entry (`clash_api_address` or
`clash_api_path`) adds setup notes to active `/connections` objects, over HTTP and
WebSocket. It defaults to false; changing it requires a restart.
If any controller enables it, all controllers expose notes. In zashboard, open a
connection's details and select **Raw** to inspect `notes` (`elapsedUs`, `phase`,
`text`), alongside its existing generation, destination, selected chain, and rule
metadata.

Notes describe preparation, routing choices, inbound-resolver calls, and outbound
setup. They are best-effort: rejected/failed setup and closed connections have no
retained history or separate debug endpoint. A dashboard may retain previously
sampled connections, but short-lived connections can be missed. DNS notes cover
existing routing/dial call boundaries, not resolver cache/upstream internals or
remote DNS. Initial UDP prechecks and local-DNS handling are not observed.
Notes contain hostnames and addresses, never payloads, credentials, or error
messages; errors use only their kind.
They may reveal outbound proxy server hostnames and IP addresses not otherwise
exposed by the API.

At most 256 connections (including pending setup) collect notes at once. Each
buffer holds 32 events with at most 128 UTF-8 bytes of text each, plus an overflow
summary when read. New connections skip notes while all slots are occupied.
Buffers reserve at most 8 KiB each, 2 MiB in aggregate, excluding allocator/RSS
overhead and snapshot copies/JSON. Closing or abandoning a connection releases
its buffer when its last reader finishes. The budget is shared across reloads.
With notes disabled, no note buffers or resolver wrappers are allocated.
When enabled, notes add setup work and snapshot copying/serialization: the
controller samples every second even without subscribers; HTTP requests and
custom-interval WebSocket subscriptions can request additional snapshots.

Delay tests send HTTP HEAD through actual outbounds, verify HTTPS certificates,
and never follow redirects. A leaf test is standalone, not a test of every chain
containing that leaf. Unused WireGuard nodes remain inactive and cannot be probed
until referenced by a forwarding or DNS rule. Direct probe destinations cannot be
loopback, link-local, unspecified, multicast, or synthetic fake-IP addresses.
Remote proxies may resolve names differently: this is authenticated administrative
network access, not an API for untrusted users.

The compatibility target is zashboard revision
`6225aac84439425ae4f4493437b110a314753436`, not full Mihomo parity. Only rule mode
is offered, with no synthetic `GLOBAL`. Use `disableUpgradeCore=1` in the dashboard
backend settings. Unsupported controls can still be visible: config editing,
API reload/restart, upgrades, provider updates, rule disabling, DNS/cache
maintenance, and dashboard storage sync return explicit errors, never fake success.
No UI download/hosting is included. Controller/cache entries are rejected by FFI.

See [the complete example](/examples/clash_api/). Controller connections share
a limit of 64, subscriptions 16, probes 16, and bound sockets 16. Request heads
must finish within 15 seconds of accept or the preceding response; ordinary
request bodies have a 10-second deadline and 64 KiB limit. Established subscriptions
are exempt from header idle expiry and have bounded queues/write deadlines.
Responses are limited to 32 MiB. An oversized connection snapshot closes its
WebSocket with code 1009 and reason `response exceeds 32 MiB`; tracking continues
without truncating the connection list.
Configuring a controller, `cache_file_path`, or any selector/url-test/fallback group enables the
catalog and its 16,384-node limit. Names must be nonempty, unique, at most 256
bytes, and contain no control characters. `DIRECT`, `REJECT`, and
`GLOBAL` are reserved. Configuration preparation rejects `/rules` or base
`/proxies` responses larger than 32 MiB. Group delay requests support at most
1,024 immediate members.
