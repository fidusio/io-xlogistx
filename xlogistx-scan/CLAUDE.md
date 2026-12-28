# NoSneak scanning engine (`xlogistx-scan`, formerly `no-sneak-core`)

The scanning engine: a **TLS/PQC posture scanner** and a **network scanner**, both driven by one
JSON-declared, fully non-blocking state machine. The no-sneak repo's desktop app (`no-sneak-app`)
is the front-end over this module.

> **Status (2026-09-12): merged, one generation.** This module was rebuilt from scratch on a
> single non-blocking core while the original packages stayed frozen beside it; on 2026-09-12 the
> original packages (`nmap`, `probe`, `scanners`, `services`, `tools`), their tests and their
> resources were deleted and the rebuild's package collapsed from `io.xlogistx.nosneak.v2` to
> `io.xlogistx.nosneak`. Everything the deleted generation had was carried across first; the
> analysis that proved it and the pre-merge action plan were deleted on 2026-10-26 as history
> (the git log before that date has them). The one live thing the action plan held, the
> vulnerability-scanning checklist, is *Vulnerability-scanning backlog* below.
>
> **Status (2026-09-20): the scan pipeline is fast and `-sV` is honest.** Adaptive deadlines,
> streamed probes on a priority lane, a gate that honours its caps, first-positive discovery,
> `--up-only`; `ParallelJoin` is now `CountdownMonitor`; the BCJSSE pin is gone; gated probes run
> OCSP/CRL again (they silently never had); `postgres-db` no longer claims SSH servers;
> `https-scan` also reads the `Server:` header. Design: *The scan pipeline* below; open items:
> no-sneak's repo-root `PENDING-ISSUES.md` → *Status check (2026-09-20)*.
>
> **Status (2026-09-22): the `tls-connect` tail no longer reverse-resolves its target.** The
> 2026-09-20 "TLS-1.2-only host" timeout was a 4.6 s reverse DNS lookup inside the probe's own
> deadline (zoxweb's `SSLContextInfo.newInstance()` calls `getHostName()` on the connect address);
> `ProbeSecureCallback.namedAddress` pins the host string on the resolved address so the lookup
> never happens. `https-scan` on that host 9.4–10.1 s → 4.8–5.3 s; the header `GET` is HTTP/1.1; a banner ends at its first binary byte (dropbear). 403 tests / 36 classes green.
> Open items: no-sneak's `PENDING-ISSUES.md` → *Status check (2026-09-22)*.
>
> **Status (2026-10-26): the probe set was audited for redundancy at the maintainer's request.**
> `https-classical.json` and `smtp-starttls.json` (unbundled since v1) are deleted — `https-pqc`
> with `mode: "classical"` and `smtp-starttls-pqc` cover both. `postgres-tls` was broken, not
> redundant: it opened a direct TLS session without PostgreSQL's SSLRequest, which only a
> PostgreSQL 17 with direct SSL negotiation accepts. It now sends the SSLRequest, expects `S`, and
> secures the same socket with the new **`tls-upgrade`** action (a `connect` opened with
> `upgradable: true` runs on the JSSE-capable `ProbeSecureCallback` in plaintext; the upgrade is
> zoxweb's `TCPSessionCallback.startTLS`), then reads the server version over TLS.
> `TlsUpgradeEndToEndTest` drives it against a loopback server that speaks that negotiation. The
> HTTPS trio (`https-scan` ⊃ `https-pqc`, `https-version`) is overlap by design: a fallback chain
> for a failed Bouncy Castle handshake, kept.
>
> **Status (2026-11-03): moved from no-sneak to io-xlogistx.** The module was `no-sneak-core` in
> the no-sneak reactor; it is now **`xlogistx-scan`** here (parent `io.xlogistx:xlogistx`, JDK 25
> set in its own pom) and its base package is **`io.xlogistx.scan`** (was `io.xlogistx.nosneak`).
> Host discovery came along as **`xlogistx-net`** (`io.xlogistx.net`, was `no-sneak-net` /
> `io.xlogistx.nosneak.net`), and this module depends on it (`NMapScanner`'s sweep through
> `HostScanner`, `ScanReport`'s `NSNetUtil.MAC_VENDORS`). The no-sneak app takes both as
> `io.xlogistx:*:${xlogistx.version}` jars. `DMTool` and `NoSneakUtil` (renamed `NSCoreUtil`) are
> not engine code and stayed with the app (`io.xlogistx.nosneak.app.tools`), which also drops
> `xlogistx-datastore` from this module. The `data/` DAOs keep their entity names (`probe_type`,
> `probe_group`, `report_content`).

---

## Scope of the engine

Assessment only, and that bounds the code: a probe **connects, exchanges the minimum the protocol
needs, and records facts**. It does not exploit what it finds, guess credentials, fuzz, or try to
evade logging, and the scanner stays rate-limited and bounded because a scan must never become the
outage it was run to prevent. The *Vulnerability-scanning backlog* below is a *detection*
backlog — evidence from versions, extensions and negotiated parameters. Full rules: the repo root
`CLAUDE.md` of the no-sneak repo → *Operating scope*.

## Where to read next

| Doc | Covers |
|---|---|
| `PROBE-DEFINITION.md` | **The probe definition — the one document for the probe format**, and the file to hand an AI as a skill to generate a `probe.json`: schema, every action incl. the deep-TLS ones, budgets, validation rules, recipes, worked examples, self-check. (`PROBE-CONFIG.md`, which repeated its schema, was deleted on 2026-10-26; the engine-only notes it held are *Engine reference* below.) |
  Since 2026-10-26 the pom also serves it from the classpath (`/probes/PROBE-DEFINITION.md`,
  `ProbeDefinitionLoader.probeDefinition()`) for the desktop app's Probe library and its AI hand-off;
  `bundledSource(name)` returns a bundled probe's JSON text, and `ProbeDefinition.description` is an
  optional one-line key every bundled file now carries.
| `README.md` | Module overview + the full scanner requirements document |

(`PLAN.md`, `V1-V2-MERGE-ANALYSIS.md` and `ACTION-PLAN.md`, the documents generated around the
v1/v2 merge, were deleted on 2026-10-26 at the maintainer's request; the vulnerability checklist the
action plan carried is the *Vulnerability-scanning backlog* section below. The dated status blocks
at the top of this file are the record now.)

## Architecture

One engine drives everything: a `StateMachine<ProbeContext>` (zoxweb `org.zoxweb.server.fsm`).
A JSON `ProbeDefinition` **builds** the machine — each declared state becomes a `State` carrying a
`ProbeActionConsumer` that runs one fixed, trusted **action**. The action reports an outcome
label; `ProbeContext.fire(label)` resolves the state's `on{}` map and publishes the next state's
trigger. **JSON selects and configures behaviour; JSON never executes code.**

```
ProbeChecker / NMapScanner ─▶ ProbeContext (live NIO connection, ProbeResult.Builder, watchdogs)
                                   ▼ builds + drives
                             ProbeEngine → StateMachine<ProbeContext>
                                   ▼ each state runs one Action
   connect · send · expect · starttls · tls-connect · tls-upgrade · tls-handshake · pqc-check · tls-facts
   cert-chain-validate · revocation-check · enumerate-versions · enumerate-ciphers · record · done/fail
                                   ▼
                             ProbeResult (facts only)  ──▶  grade.Grade (rules layer: letter,
                                                            PQC readiness, trust verdict)
```

Three concurrency layers, all on the shared pools:

- **Sequential** — `publishSync` on an inline executor, so a probe's steps stay on the selector or
  scheduler thread that `ProbeContext` already serialises with `synchronized`.
- **Fan-out** — `Fanout` + `CountdownMonitor`: a second `StateMachine` whose executor is
  `TaskUtil.defaultTaskProcessor()`, one `TriggerConsumer` per child, published in parallel. This
  is how version/cipher enumeration runs one connection per candidate.
- **Candidate sweep** — `ProbeChecker` launches every candidate probe at once and elects the
  highest-priority completion as soon as no better candidate can still win, then cancels the rest.

### The scan pipeline (`nmap/NMapScanner`, reworked 2026-09-20)

One scan is a chain of callback-linked stages on the caller's `NIOSocket` pools — discovery
(`xlogistx-net` `HostScanner` sweep for on-link CIDRs, TCP-ping/ICMP/ARP per host otherwise) →
reverse DNS → TCP connect scan → UDP scan → probes → one `finish`. Every stage boundary is a
`CountdownMonitor`, which is an atomic countdown, not a thread join: the last child to report runs the
continuation on its own thread. Nothing parks. What the 2026-09-20 pass changed, and why (a
`/24 × 1024 ports` went 136 s → 6 s):

- **Adaptive connect deadline.** `connectTimeoutMs` = 10 × the host's discovery RTT, clamped to
  [`--min-rtt-timeout` (500 ms default), `-t`]. A silently dropped port used to hold a slot for the
  full `-t`; on a LAN that *was* the scan. A swept host with no RTT (own address, passive-only
  neighbour) inherits the segment's median. No RTT at all (`-Pn`) keeps `-t`.
- **Probes streamed from the connect.** With `-sV` the `ProbeChecker` is built before the first
  connect and a port's sweep is launched from its connect callback as a further child of the host's
  barrier (`CountdownMonitor.addChild`: register, release the connect's gate slot, then launch), so
  identification overlaps the filtered-port timeouts. `probeStage` itself now covers only UDP.
  Candidate starts are admitted on the gate's **priority lane** (`ConnectionGate.submitFirst`):
  same window and pacer, but ahead of the queued port connects — without it the first `-sV` run
  showed every probe waiting 30–58 s behind ~20k queued connects. A bare `-sV` runs the whole
  catalog; `--probes` names a subset, and (2026-10-26) a named set that matches nothing **probes
  nothing** — `buildChecker` returns a null checker with the warning *nothing probed* — rather
  than falling back to everything (`ExtraProbeCatalogTest.onlyUnknownNamesProbeNothing`).
- **Named probes decide the ports when none are typed (2026-10-31).** The maintainer: "if the
  ports are not set and probes were selected we scan the probe default port per probe". The
  catalog is now resolved before the first connect (`selectedCatalog`, split out of
  `buildChecker`) and `resolvePorts` picks the list: typed `-p` ports win; with none typed and
  `--probes` named, the scan covers the union of the selected definitions' declared ports
  (`NMap.probePorts`, per transport — a UDP probe's ports join the UDP list and turn that stage
  on); a bare `-sV`, or a named set that declares no port (`tls-scan` alone, with a warning),
  keeps `NMap.DEFAULT_PORTS` (1-1024). What was scanned is on the report
  (`tcpPortsScanned` / `udpPortsScanned`; the XML `services` attribute reads it). And
  **`--probe-match first|all`** (`NMapConfig.ProbeMatch`, default first) picks the checker's
  sweep per open port: first is `check` (the highest-priority identification wins, the rest are
  torn down, as always), all is `checkAll` — every identification is kept on
  `PortReport.probes`, the first of them also as `probe`, and the JSON carries a `probes` list
  beside `probe` when there is more than one. `ProbePortsTest` (9, pure) and two
  `NMapScannerEndToEndTest` cases (two extra probes declared on the loopback port, no `-p`:
  one port scanned, first keeps alpha, all keeps alpha and beta) pin it.
- **`ScanGate` honours caps above 1000/s.** zoxweb `RateController` paces in whole milliseconds, so
  every cap ≥ 1000/s had collapsed to one launch per ms (`-T4`/`-T5` were no faster than `-T3`).
  The gate now spends a quantum of `maxPerSec/1000` launches per slot — still leaky, still
  `RateController`. `ScanGateThroughputTest` measures it (≈1990/s at 2000, ≈9900/s at 10000).
- **NIOSocket's connect monitor is released.** `addClientSocket` arms an `NIOChannelMonitor` that
  only a *successful* connect cancels; the port callback's shorter deadline fires first, so it
  hands `nio.abortClientSocket(key)` in via `PortScanCallback.releaseWith`. Two timers by design:
  the monitor is deliberately coarse (whole seconds — it is armed *before* `connect()` is
  initiated, so a millisecond monitor could race the connect itself), the callback's is the
  precise one. The probe path already did this through `ProbeTransport.abort`.
- **`--up-only`** lists only live hosts in every formatter (`ScanReport.hostsToRender()`); the
  run-level up/down/total counts still cover the range.
- **Per-host discovery decides at the first positive.** A non-CIDR target runs ARP, ICMP and the
  TCP-pings in parallel; the host is handed to the next stage the moment any of them says up (the
  outstanding TCP-pings are aborted), not when the slowest has timed out. A down verdict still
  waits for every unit. With `-sV`, a port that no tier-1 probe declares (53/tcp, say) still costs
  one full `-t` while every fallback candidate waits its `expect` timeout — inherent, `-t 2` on a LAN.

Recommended shape on a wired LAN: `10.0.0.0/24 -T5 --min-rtt-timeout 200 --max-inflight 4096
--up-only --open`, and `-sV` when identification is wanted.

Three distinct TLS paths — pick deliberately when writing a probe:

| Path | Mechanism | Use for |
|---|---|---|
| `tls-handshake` | Bouncy Castle on the already-open channel | PQC classification, cert facts, STARTTLS upgrades |
| `tls-connect` | JSSE (`ProbeSecureCallback`, trust-all, RSA-capable) | talking *through* TLS (e.g. reading an HTTPS `Server:` header) |
| `starttls` | plaintext → TLS mid-session, then BC | SMTP/IMAP/POP3/FTP-style upgrades |
| `tls-upgrade` (2026-10-26) | plaintext → JSSE mid-session on a `connect` opened `upgradable` (zoxweb `TCPSessionCallback.startTLS`) | talking *through* TLS after a binary preamble: PostgreSQL's SSLRequest, then the StartupMessage over TLS (`postgres-tls`, `TlsUpgradeEndToEndTest`) |

Only the BC path can classify PQC — JSSE does not surface the negotiated key-exchange group.

> `NMapConfig.Timing implements GetDisplayName` (2026-10-26): the display name is the `-T` token, which
> is what the desktop form's segmented control shows; nothing in the engine reads it. Since 2026-10-27
> it also implements `GetDescription`: the three knobs in words plus the template's role (*256 in
> flight, 2000 per second, 5 s timeout (default)*), the segment's tooltip on the form.

## Engine reference

> Folded in from `PROBE-CONFIG.md` on 2026-10-26, when that file was deleted: its schema and
> action sections had become an unchecked copy of `PROBE-DEFINITION.md`, which is the one
> probe-format document (the app shows it, the assistant receives it, `ProbeDefinitionGuideTest`
> pins it to the loader). What follows is only the engine side.

**Candidate selection (`ProbeChecker`).** Two tiers: tier 1 = the probes whose declared `ports`
include the target, highest `priority` first; tier 2 = the remaining transport-compatible probes
as a fallback (a service on a nonstandard port is still detected), minus the `portScoped` ones.
Tier 1 always outranks tier 2. **match-first** (`check`, the default): every candidate runs
concurrently, the highest-priority probe that reaches a clean `done` wins the instant no
higher-priority candidate can still complete, the rest are aborted. **match-all** (`checkAll`,
`--all`): every candidate runs and every completion is returned in priority order. The nmap
scanner's catalog merges bundled and subject-authored definitions **by name**: a stored probe
with a bundled name replaces it (warning names the shadowed probe), a second stored definition
with a used name is ignored (warning), and `--probes` names that match nothing probe nothing.
`NMapConfig.bundledCatalog = false` (2026-11-02; set in code, never a command-line option)
leaves the bundled definitions out, so the catalog is exactly `extraProbes` — the desktop
app's case, whose subject owns a copy of every probe since that day; the CLI keeps the
default and the bundle (`ExtraProbeCatalogTest.withoutTheBundleTheCatalogIsExactlyTheExtras`).
The nmap scanner runs match-first unless `--probe-match all` is given (2026-10-31), and with
`--probes` and no `-p` it scans the named probes' declared ports (*The scan pipeline*).

**Result fields (`ProbeResult`, facts only).** `service`, `service-version`, `service-<name>`
(captures), `tls-state` (`NONE` / `DIRECT_TLS` / `STARTTLS_UPGRADED`), `pqc-status` (`PQC` /
`CLASSICAL` / `NOT_READY` / `UNKNOWN`), `tls-version`, `cipher-suite`, `key-exchange-group`,
`key-exchange-algorithm`, `cert-subject` / `-issuer` / `-not-before` / `-not-after`,
`cert-validity`, `cert-signature-type` / `-algorithm`, `cert-public-key-type` / `-size`,
`cert-signature-pqc`, `cert-hostname-match` + `-message`, `cert-chain-trust` + `-message`,
`cert-chain-time-validity`, `cert-chain[]` (index, subject, issuer, dates, `time-valid`,
`validity-state`, `self-signed`, `is-ca`, `role`), `revocation-status` / `-method` / `-date` /
`-reason`, `supported-protocol-versions`, `supported-cipher-suites`,
`supported-cipher-suite-details[]` (name, version, strength, key-exchange, authentication,
encryption, mac, `forward-secrecy`), `server-cipher-preference` + `-mode`,
`server-cipher-ranking`, `supported-groups`, `server-group-preference`, `complete`, `success`
(a string, so `false` survives the default serializer), `error-message`, `note`, `duration-ms`,
`connections[]`. The REST body adds `total-scanned`. Tri-state facts are **strings, not
booleans** (rule 6 below).

**Verdicts (`grade.Grade`).** `verdict()` is one `TrustVerdict` — `TRUSTED` / `EXPIRED` /
`NOT_YET_VALID` / `UNTRUSTED_CHAIN` / `CHAIN_TIME_INVALID` / `REVOKED` / `UNKNOWN`, in that
precedence; a trust failure grades **T**, `REVOKED` **F**. `letter()` is awarded only on evidence:
`A` needs `enumerate-versions` to have run; a negotiated deprecated version still downgrades.
Cipher tiers in SSL Labs' order: insecure (RC4, NULL, EXPORT, DES, anonymous) caps at **C**, weak
(static RSA/ECDH key exchange, 3DES) caps at **B**, forward-secret CBC is an advisory only.
`advisories()` never change the verdict (hostname mismatch; PQC key exchange under a classical
signature). **Obsolete certificate warnings (2026-12-07):** three more advisories, read from the
leaf's recorded facts — a valid certificate with 30 days or fewer left (`EXPIRING_SOON_DAYS`,
from `cert-not-after`), a signature hash of SHA-1, MD5 or MD2 (`cert-signature-algorithm`), and
a small key (RSA under 2048 bits, EC under 224; `cert-public-key-size`). **The last two lower
the letter** (same day, the maintainer: "lower the grade for weak signature and small key like
SSL Labs"; `Grade.certificateCap`): an obsolete signature hash or an insecure key (RSA under
1024 bits, EC under 160) grades **F**, a small key caps at **B**; the cap never raises a worse
letter, and it grades a shallow probe too (a bad certificate is positive evidence, like a
negotiated deprecated version). Expiring soon stays an advisory. The trust verdict is not
touched: SSL Labs reports a SHA-1 leaf as not trusted (T), here it is F with the chain's own
verdict, so no `TrustVerdict` was added. **The grade in the scan's JSON is fields (same day):** a port's `grade`
is `Grade.toNVGenericMap()` — `letter` (absent when none is awarded; it was named `grade` until
that day, in the checker service's output too), `pqc-readiness`, `trust-verdict`, `trust-reason`
and `advisories` as a list. Before, `ScanReport` wrote `Grade.toString()` there as one line; the
normal text output and the CSV still do. A report saved earlier keeps the one-line form, which
the app still reads (it splits that line's advisories on commas, so a new advisory's text is
kept free of commas). Pinned by `GradeTest`.

**The bundled `rdp` probe (2026-12-07,** the maintainer's own definition, corrected and
bundled on request: "add it to the bundled probes"**).** Remote Desktop on 3389, the second
user of `tls-upgrade` after `postgres-tls`: `connect` with `upgradable`, one X.224 connection
request offering TLS and CredSSP (`hex:030000130ee000000000000100080003000000`, 19 bytes),
`expect` on the confirm's negotiation block, then `tls-upgrade` when the server selected TLS
or CredSSP. Notes: `rdp-tls`, `rdp-tls-handshake-failed`, `rdp-standard-security` (protocol 0,
or an old server's bare confirm with no negotiation block), `rdp-negotiation-failed`,
`rdp-other-security`. Two traps the patterns carry: the byte after the response type is a
**flags** byte that Windows sets (0x0f, 0x1f), so it is matched as any byte — with `\x00`
there no modern server was recognised; and the confirm's five reference bytes are `[\x00-\xff]`,
never `.`, which does not match a line-feed byte. It sends nothing after the negotiation: no
login, no MCS. Limits: `tls-upgrade` records the version and the cipher only, so there are no
certificate facts, no certificate warnings and no version enumeration for RDP; that needs the
BC handshake to run after a binary preamble, which is not built. Not port-scoped, like
`postgres-tls`, so under `-sV` it is a tier-2 candidate on other ports. Checked by the loader
tests and against hand-built replies; **not run against a live RDP server**.

**The bundled `telnet` probe (same day;** "add the telnet probe to the bundled probes"**).**
Ports 23 and 2323, priority 60. It only listens: `connect`, then `expect` on what the server
says first, with no `send` anywhere (`TelnetProbeTest.theProbeOnlyListens`). Two rules: an
option negotiation at the start, `^\xff[\xfb-\xfe][\x00-\xff]` (IAC WILL / WONT / DO / DONT,
note `telnet-cleartext`), or a buffer that ends on a prompt, `login:` / `username:` /
`password:` (note `telnet-cleartext; login-prompt`). The finding is the open service itself:
Telnet carries passwords unencrypted. It answers no option, so a server that waits for the
client's reply before printing its banner is still identified by its negotiation, without a
banner; no version is captured. A server that says nothing on connect times out and is not
identified. Not port-scoped. Checked against hand-built greetings (SSH, FTP, SMTP, POP3, HTTP
and an RDP confirm are not taken for it); **not run against a live Telnet server**.

**The bundled `ldaps` probe (same day;** "add the ldaps probe to the bundled probes"**).**
LDAP over TLS on 636 and 3269 (the Global Catalog), priority 72, **port-scoped**, watchdog 90 s.
It is `https-scan`'s shape with LDAP in the place of the HTTP header: `tls-handshake` (pqc),
`pqc-check`, `cert-chain-validate`, `revocation-check`, the three enumerations, then a second
connection (`tls-connect`) that sends **one anonymous RootDSE search** (base object empty,
scope base, filter `objectClass` present, no attribute named; the 39 bytes are decoded as
ASN.1 by `LdapsProbeTest`) and expects an LDAP message with the same id carrying a
searchResEntry or a searchResDone — a refusal of anonymous reads is a searchResDone too, so it
still confirms the service. Notes: `ldaps`, or `ldaps; no-ldap-reply` when the port speaks TLS
but answered no LDAP (the TLS facts and the grade are kept either way). It sends no bind, so
no credential of any kind, and captures nothing from the reply. So the certificate warnings
and the obsolete-version findings of the grade apply to a directory server. On 636 it outranks
`tls-scan` (71) under match-first. **Not run against a live directory server.**

**Three TLS probes where there were five (2026-12-28;** the maintainer: "I think we have too
many. We need to consolidate them", then "go ahead with the three-probe version and rename TLS
quick instead of HTTPS PQC"**).** The bundled list is 26.
- `https-scan` and `tls-scan` (the two full assessments) each carry the NSA advisory `policy`
  block, copied whole from `nsa-advisory-scan.json` (8 rules, id `NSA-PP-26-4956`). No new
  action runs: both already collect the groups, the versions and the chain's keys. Their
  reports now have the grade's `policy` block on every run; the letter is not moved.
- `nsa-advisory-scan.json` is deleted (nothing of its own left) and so is `https-version.json`
  (`https-scan` reads the same `Server` header).
- `https-pqc.json` is **`tls-quick.json`**: one handshake, PQC readiness and certificate
  facts, no HTTP request. Its service label is `tls` (it was `https`, which nothing checked);
  ports 443 and 8443, port-scoped and priority 70 as before.
- Where older notes in this file say `https-pqc`, read `tls-quick`; `https-version` and
  `nsa-advisory-scan` are gone. A subject seeded before keeps their old copies until they
  delete them; *Restore bundled probes* adds `tls-quick`, and brings the new `https-scan` /
  `tls-scan` only to a subject who deleted theirs.
- Tests: `ProbePolicyTest` (the two scans carry the policy, no other bundled probe does),
  `GradePolicyTest` reads the policy from `https-scan`, `ProbeDefinitionLoaderTest`; suite
  475 / 475. Not run against a live server after the change.

**Stop ends a scan at once (2026-12-26;** the maintainer: "I cannot cancel the probe … the
application hangs", then "fix the Stop hang with the three changes"**).** Two causes, both
measured before the fix:

- **The queue was still paced after a stop.** Every launch waiting in `ScanGate` went through
  the pacer only to find the scan stopped and complete its unit: 28,000 queued connects at
  2000 per second held the report back 14 s, a /24 on 1-1024 about two minutes. Now
  `ScanGate.cancel()` hands the whole queue over on the calling thread, and every later submit
  runs at once; `NMapScanner.scan` registers it as the handle's **last** cancel action. The
  rate cap and the window are not weakened: they limit what goes on the wire, and a launch of
  a stopped scan sends nothing (the handle's flag is set, the discovery session is closed and
  the sweeps are cancelled before the gate lets go). Keep that order; a new launch site must
  check `handle.isCancelled()` first, as the existing ones do.
- **A pattern that ran away held its probe for good.** `expect` matches under the context
  monitor, and `cancel()` and the overall watchdog both wait on that monitor, so a pattern
  that backtracks without end (`^(.*a){12}$` on 40 letters) blocked the stop and the scan
  never ended. One pass of the matcher now has a limit, `ProbeContext.MATCH_BUDGET_MS`
  (1000 ms, all patterns of the state together): the text is read through `DeadlineText`,
  whose `charAt` throws once the deadline has passed. The probe then takes its `error`
  outcome with the error message *expect pattern did not finish within 1000 ms*.

The third change is in the app (the Stop button's cancel runs off the event thread).
`ScanGateTest.cancelHandsTheWholeQueueOverAtOnce`,
`NMapScannerEndToEndTest.aStoppedScanDoesNotWaitForItsQueueToBePaced` (loopback, 2,000 ports
at 10 per second, report within 3 s of the stop) and
`ProbeContextTest.aPatternThatRunsAwayFailsTheProbeInsteadOfHoldingItForGood`. Not bounded:
patterns matched anywhere else than `expect`.

**Six bundled network-service probes (2026-12-24;** the maintainer: "generate ldap, vnc, x11,
MSRPC, rpcbind probes", then "move them to the bundled probes"**).** Each identifies its
service by the protocol's ordinary first exchange and stops: no bind, no login, no credential,
nothing listed or read. Priority 60 (`ldap` 65).
- **`ldap`** (389, 3268): one StartTLS extended request. Accepted: `tls-upgrade` in place,
  note `ldap-starttls`, TLS version and cipher recorded. Refused (any other ExtendedResponse):
  `ldap-cleartext; no-starttls`. A failed handshake: `ldap; starttls-handshake-failed`.
- **`vnc`** (5900 to 5903): reads the `RFB xxx.yyy` greeting (the headline version), answers
  `RFB 003.008` (or `003.003` to a 3.3 to 3.6 server) and reads the offered security types.
  Notes: `vnc; authentication-required`, `vnc; no-authentication` (type None offered, an open
  desktop), `vnc; connection-refused-by-server`. It selects no type.
- **`x11`** (6000 to 6003, **port-scoped**: the reply has no strong signature): one
  12-byte setup request with no authorization. `x11; open-no-access-control` with the vendor
  as the version, or `x11; access-control-on` with the refusal reason as `service-reason`.
- **`msrpc`** (135): one DCE/RPC bind to the endpoint mapper interface. `msrpc;
  endpoint-mapper` on a bind acknowledgement, `msrpc; bind-rejected` on a refusal. No request
  follows the bind. **Run live** against a Windows machine's own 135.
- **`rpcbind`** (TCP 111) and **`rpcbind-udp`** (UDP 111, service `rpcbind`): one call to the
  portmapper's empty NULL procedure (program 100000, version 2). `rpcbind`, or `rpcbind;
  call-denied`. It does not list the registered programs.

`NetworkServiceProbesTest` (7) matches hand-built replies of each protocol. **Not run against
a live LDAP, VNC, X11 or rpcbind server.** With every probe selected and no port typed, a scan
now also covers 111 (TCP and UDP), 135, 389, 3268, 5900 to 5903 and 6000 to 6003. A subject of
the desktop app who signed in before gets them through *Restore bundled probes*.

**Enumeration budget.** A deep probe opens at most 5 (versions) + 44 (ciphers) + 2 (preference)
+ 10 (groups) (+ up to 10 ranking steps) child connections, bounded by
`ProbeContext.MAX_ENUMERATION_CHILDREN` (64) and the probe's `overallTimeoutSec`; at most
`maxInFlight` (default 8) are open at once through `Fanout.runBounded`, and on a gated checker
every child is counted against the scan window through `GatedProbeTransport`.

**CLI.** `java io.xlogistx.scan.ProbeChecker <host> <port> [timeoutSec] [--all|--first]
[--tcp|--udp] [probe.json …]` — match-first over the bundled probes by default; explicit files run
those probes only. The nmap CLI is `io.xlogistx.scan.nmap.NMap` (see *The scan pipeline*):
`-p` optional — with `--probes a,b` and no `-p` the named probes' declared ports are scanned —
and `--probe-match first|all` (2026-10-31).

**REST (`service/Checker`, `/check-qdz/{domain}/{detailed}`).** Fully asynchronous, and that is a
correctness requirement: the handler runs on the same pool the probes need, so a blocking wait
starves it. The handshake with `NIOHTTPServer` has two halves, both required: return
`Boolean.FALSE` (the endpoint owns the response) and install a `ProtoSession` whose `canClose()`
stays false until the response is written. A scheduled backstop answers `504`. The body is
rendered with the include-defaults renderer. `Checker.checkQDZDirect("host:443")` is the
server-free, blocking entry point for a `main` or a test; never call it from a pool worker.
Verified: 32 concurrent requests on an 8-thread pool all `200` in about 6 s.

**UDP scan (`-sU`, `nmap/UdpScanCallback`).** One connected ephemeral datagram socket per
host:port, one datagram, one retransmit at half the budget; any reply → `open`, ICMP
port-unreachable → `closed`, other unreachables → `filtered`, silence → `open|filtered`. Payloads
(`UdpProbePayloads`): a recursive A query on 53, an NTPv4 request on 123, one zero byte
elsewhere — **no SNMP probe**, because sending `public` to see who answers is a credential
guess. The probe stage runs the UDP probes on the ports that answered, **and on a silent
(`open|filtered`) port that a selected UDP probe declares** (2026-12-04,
`NMapScanner.probeableSilent` / `ProbeChecker.declares`): the maintainer's OpenVPN probe on
1194 was never run, because OpenVPN answers only its own reset packet and the scan's datagram
is empty. A silent port its probe identifies becomes `open`; one nothing identifies stays
`open|filtered` with no probe result; silent ports no probe declares are still not probed
(`NMapScannerEndToEndTest.aSilentUdpPortIsProbedWhenASelectedProbeDeclaresIt`, against a
datagram socket that answers only a client hard reset). **The payload "elsewhere" was an
empty datagram until 2026-12-04 and it never left the machine:** a connected
`DatagramChannel` returns from `write` and from `send` without sending when the buffer is
empty (measured on JDK 25 on Windows, loopback: nothing arrives; one byte does, and a closed
port then raises `PortUnreachableException`). So every UDP port but 53 and 123 read
`open|filtered`, a closed one included. `PROBE-DEFINITION.md` §13 (2026-12-05) asks for one JSON object per transport, each in its
own fence with its own name, when a service runs over TCP and UDP; no-sneak's *Save as probe*
stores every such block. `UdpProbePayloads.ONE_BYTE` (one zero byte) replaced
it; `NMapScannerEndToEndTest.aUdpPortNothingListensOnIsClosed`. Sending the empty datagram
before `connect` was tried and dropped: it arrives, but the closed port's ICMP error is then
lost (loopback, Windows). Linux and macOS not run.

**Still deferred.** An `-O`-style open-port heuristic needs its own flag name (`-O` is rejected
as nmap's fingerprint flag); a native raw-socket layer for accurate port state; `Checker`'s
private-IP guard is a literal-prefix match (`10.`, `192.168.`, `172.16-31.`) that lets
`127.0.0.1`, `169.254.169.254`, `[::1]` and inward-resolving names through — **fix before
exposing the endpoint**; end-to-end runtime testing of the DM tools.

## Non-negotiable rules

1. **One generation.** No class, package or resource path carries a generation suffix; the deleted engine is never reintroduced from history.
2. **Nothing blocks.** No `Thread.sleep`, no blocking sockets, no `future.join()/get()` on a live
   path. Every wait is a task on `TaskUtil.defaultTaskScheduler()`; every connection is on the
   shared `NIOSocket`. (The CLI/test convenience wrappers block by design and say so.)
3. **No `MonoStateMachine` anywhere.** Use the trigger-based `StateMachine`; for concurrency use
   its native `publish`/`publishSync` dispatch via `Fanout`, not hand-rolled threads.
4. **Bouncy Castle is the only crypto library**, and reusable crypto/utility helpers belong in
   `opsec/OPSecUtil` (a separate module that survives the merge) — not here.
5. **`ProbeResult` is facts-only.** Verdicts, grades and scores belong in `grade.Grade`, which
   reads recorded facts and makes no network calls.
6. **Tri-state facts serialize as strings, not booleans** — `GSONUtil.toJSONDefault` omits default
   values, so a `false` boolean silently vanishes and becomes indistinguishable from "not
   checked". Render with `toJSONGenericMap(m, true, true, false)` where you control the renderer.

## Layout

```
io.xlogistx.scan
├── ProbeChecker            library API + CLI: two-tier candidate selection, concurrent sweep
├── model/                  ProbeDefinition · ProbeState · PatternRule · ProbeDefinitionLoader (validates)
├── runtime/                ProbeContext (the engine's config object) · ProbeEngine · Fanout · CountdownMonitor (the countdown barrier, formerly ParallelJoin)
│                           ProbeTCPCallback (raw) · ProbeSecureCallback (JSSE) · ProbeUDPCallback
├── action/                 the fixed action library + ActionRegistry (name → singleton)
├── tls/                    PQCHandshakeStateMachine · PQCSessionConfig · PQCTlsClient (BC, ML-KEM groups)
├── analysis/               TLSProbeCallback base · Cipher/VersionProbeCallback · RevocationChecker
├── grade/                  Grade — letter, PQC readiness, TrustVerdict, advisories
├── result/                 ProbeResult (+ CertInfo, ConnectionTrace)
├── nmap/                   NMapScanner (staged; adaptive deadline, streamed probes) · NMap CLI (+ formatCommand, the
│                           inverse of parseCommand for the app's scan form, 2026-10-24; NMapFormatCommandTest) · PortScanCallback (ms deadline
│                           + releaseWith) · UdpScanCallback · ReverseDnsCallback · ScanGate (window + per-slot quantum) · output/
│                           ScanReport's host JSON carries `macVendor` (2026-10-25): the manuf full name from
│                           NSNetUtil.MAC_VENDORS (xlogistx-net), a table the app fills from its store after a
│                           login; absent when the table does not know the prefix (ScanReportMacVendorTest)
├── data/                   ProbeType · ProbeGroup · ReportContent — the DAOs the desktop app persists per subject
└── service/                Checker — REST /check-qdz/{domain}/{detailed}
                            (tools/ — DMTool, NoSneakUtil — moved to no-sneak-app on 2026-11-03)

src/main/resources/probes/   28 bundled probe definitions (`ProbeDefinitionLoader.BUNDLED`; six network-service probes added 2026-12-24; counted as 21 before, 18 until `rdp`, `telnet` and `ldaps` were added on 2026-12-07, below; the 2 unbundled ones were deleted 2026-10-26); the CLI's catalog, and
                            what the desktop app copies into each subject's own probes at their first login (2026-11-02)
src/test/java/io/xlogistx/scan/     403 tests in 36 classes, all green (2026-09-22); + nmap/ProbePortsTest and two end-to-end cases (2026-10-31) + ScanNIOHTTPServer harness. Pure and socket-free except
                                    nmap/NMapScannerEndToEndTest (a loopback listener) and nmap/ScanGateThroughputTest
                                    (measures the gate on real pools); model/ProbeDefinitionGuideTest pins
                                    PROBE-DEFINITION.md to the loader
```

## Build, test, verify

```bash
mvn clean install -pl xlogistx-scan -am      # from the io-xlogistx root; -am builds xlogistx-net too

# tests are skipped by the parent pom (xlogistx-mvn sets <skipTests>true</skipTests>)
mvn -pl xlogistx-scan test -DskipTests=false -Dtest='io.xlogistx.scan.**'

# live check against a real endpoint
mvn -pl xlogistx-scan dependency:build-classpath -Dmdep.outputFile=cp.txt -DincludeScope=runtime
java -cp "target/classes;$(cat cp.txt)" io.xlogistx.scan.ProbeChecker example.com 443
```

**Environment gotcha that will mislead you:** if a TLS-intercepting proxy is installed locally
(Avast, on the maintainer's machine), every scanned chain re-signs to the proxy's root and reads
`cert-chain-trust: UNTRUSTED_ROOT`, and Maven cannot reach central (`PKIX path building failed`).
Neither is a code defect. Import the proxy's root into a copy of the JDK `cacerts` and point
`javax.net.ssl.trustStore` at it (`MAVEN_OPTS` for Maven, `-D` for a CLI run) — that also lets you
exercise the `TRUSTED` path.

**The same product's mail shield fakes open ports.** Seen 2026-09-20: ports 25 110 119 143 465
563 587 993 995 reported `open` at 0 ms on *every* live host of a `/24`, printer and routers
included, because the shield completes the TCP handshake locally before any packet leaves the
box. The scanner reported what it observed — a completed handshake — and that is where it stays:
a heuristic to flag the pattern was proposed and **declined by the maintainer** (antivirus
problem, product-specific, more false positives; do not reopen). Scan with the shield off, or
from a box without one. Turning it off on Windows hands the box to Windows Firewall, whose stealth
mode drops rather than resets, so the scanning host's own closed ports then read `filtered`.

**BCJSSE (2026-09-20):** the P23 workaround — `tls-connect` minting its engine from `SunJSSE` by
name because the published `bctls-jdk18on` 1.86 could not create an `SSLEngine` on JDK ≥ 9 — is
**removed**, with its canary, at the maintainer's request after the canary fired on the local
repository's `bctls` 1.85. `ProbeSecureCallback.tlsContext` takes the JCA default (BCJSSE under
`SecUtil`'s registration); `TlsConnectContextTest` pins that it mints an engine and names the
provider on failure. If a broken `bctls` ever returns to the classpath, that test is where it shows.
The same test pins (2026-09-22) that the connect address the callback hands the framework carries
its host name — zoxweb mints the engine from `getHostName()`, which on a bare IP literal is a
reverse DNS lookup that cost this probe its whole deadline on the maintainer's segment. Never
build that address from `new InetSocketAddress(String, int)` again; go through `namedAddress`.

**Running the suite on the Windows box:** `mvn test` cannot (no surefire provider cached). Either
IntelliJ per class, or the hand-rolled JUnit launcher in `.claude/tools/` (`RunTests.java` +
`cp.txt`; whole suite ≈ 15 s). `cp.txt` is a snapshot and drifts — the launcher jar and the Bouncy
Castle versions both had to be repointed on 2026-09-19/20; a wave of `NoClassDefFoundError` from
the launcher means the snapshot, not the code.

Live verification is the primary gate for anything touching the network; the unit tests
deliberately touch no sockets, save the two named above (loopback and local pools only).

## Vulnerability-scanning backlog (SSL Labs parity checklist)

> Moved here from `ACTION-PLAN.md` → *Pending Issues / Next Steps → item 1* on 2026-10-26, when
> that file (pre-merge history otherwise) was deleted with `V1-V2-MERGE-ANALYSIS.md`. This is
> the engine's largest remaining gap: nothing on it is implemented. It wants a new action (e.g.
> `vuln-check`) plus registry, loader and `PROBE-DEFINITION.md` entries. Pinned as P17 in
> no-sneak's `PENDING-ISSUES.md`: recorded, deliberately not scheduled.

Goal: parity with the SSL Labs / `testssl.sh` posture report. All probes must honor the no-sneak
rules (pure NIO callbacks, BC TLS API, exactly-once completion, soft-fail/bounded, never hang the
scan).

**Rules every check on this list must honour, on top of the engine rules:** each item is answered
by *observation* — advertised version, extension presence, negotiated parameters, alert behaviour
on an ordinary handshake — never by exploiting the weakness. No check may attempt to read peer
memory, extract plaintext, corrupt session state, or drive a target into an error loop, and nothing
on this list justifies an unbounded or unthrottled connection budget. Where a finding is not
decidable without an exploit attempt (Heartbleed, Ticketbleed), report it from version/extension
evidence with explicit confidence and stop there. Anything that cannot be established that way
stays unimplemented.

**a. Padding-oracle & CBC family**
- [ ] POODLE (SSLv3 padding oracle)
- [ ] POODLE-TLS (TLS CBC padding oracle — distinct from SSLv3)
- [ ] Zombie POODLE
- [ ] GOLDENDOODLE
- [ ] Sleeping POODLE
- [ ] OpenSSL 0-Length padding-oracle
- [ ] BEAST (TLS 1.0 CBC)
- [ ] OpenSSL Padding Oracle (CVE-2016-2107)

**b. Named-CVE / implementation probes**
- [ ] Heartbleed (CVE-2014-0160) + Heartbeat extension presence
- [ ] Ticketbleed (CVE-2016-9244)
- [ ] OpenSSL CCS injection (CVE-2014-0224)
- [ ] ROBOT (RSA PKCS#1 v1.5 oracle)
- [ ] DROWN (SSLv2) + SSL 2 handshake compatibility
- [ ] SWEET32 (64-bit block ciphers)

**c. Renegotiation**
- [ ] Secure renegotiation (RFC 5746) supported
- [ ] Secure client-initiated renegotiation
- [ ] Insecure client-initiated renegotiation

**d. Protocol posture / downgrade**
- [ ] Downgrade prevention (TLS_FALLBACK_SCSV)
- [ ] SSL/TLS compression (CRIME)
- [ ] RC4 as an explicit posture item
- [ ] Forward Secrecy robustness rating
- [ ] ALPN / NPN advertised
- [ ] Session resumption (caching) / (tickets)
- [ ] OCSP stapling as a posture item (yes/no; we already *consume* stapled OCSP for revocation —
      surface it here too)
- [ ] TLS 1.3 0-RTT / early-data enabled

**e. Key-exchange parameter hygiene**
- [ ] Uses common DH primes
- [ ] DH public server param (Ys) reuse
- [ ] ECDH public server param reuse
- [ ] Supported Named Groups *enumeration* (report the server's accepted set + preference; today
      we only advertise our groups)

**f. Intolerance / robustness probes**
- [ ] Long handshake intolerance
- [ ] TLS extension intolerance
- [ ] TLS version intolerance
- [ ] Incorrect SNI alerts

**g. Pinning & transport (overlaps the HTTP-headers item)**
- [ ] HSTS + preload status
- [ ] HPKP, HPKP report-only, static pinning (legacy/deprecated — detect & report)

**Alongside it, from the same list:** HTTP security-header analysis (HSTS, CSP, X-Frame-Options,
X-Content-Type-Options, cookie Secure/HttpOnly/SameSite); the grading engine's remaining parity
items (A+ needs HSTS etc., the intolerance/renegotiation/SCSV inputs above, key-size rules —
letter, PQC readiness, trust verdict and advisories shipped in `grade.Grade` on 2026-09-11); and,
lower priority, CNSA 2.0 timeline rules, HTML reports, further REST endpoints, connection pooling,
integration tests against real servers.

## Next up

1. **Vulnerability scanning** — the largest gap; nothing is implemented. The SSL-Labs parity
   checklist is the *Vulnerability-scanning backlog* section below (padding-oracle family,
   named-CVE probes, renegotiation, downgrade posture, DH/ECDH hygiene, intolerance). It wants a
   new action (e.g. `vuln-check`) plus registry + validator entries.
2. ~~**FSM traversal tests**~~ — **done 2026-09-11:** `ProbeTransport` is the seam,
   `runtime/ScriptedTransport` + `ManualScheduler` drive `ProbeContextTest` (banner match, split
   reads, `nomatch`, `error`, both timeouts, the watchdog, reconnect, STARTTLS, cancel),
   `TlsAnalysisContextTest` and `TlsEnumerationContextTest` the TLS actions; `TlsUpgradeEndToEndTest`
   (2026-10-26) covers `tls-upgrade` on a loopback server. What still needs a live server: the
   Bouncy Castle handshake bytes themselves and `tls-connect` over JSSE.
3. **HTTP security headers + CNSA 2.0 compliance** — the remaining Sprint 4/5 features.
4. **Merge chores** — done 2026-09-12 (packages collapsed, `/probes/` bundled, docs at the module
   root, `http_server_config.json` on `service.Checker`).
5. **Smaller open items** — none left from the old list (C1, the `DMTool` Mongo default, closed
   2026-09-12: the URL now comes only from `db-url=`, `NOSNEAK_DB_URL` or `-Dnosneak.db.url`; `DMTool`
   lives in no-sneak-app since 2026-11-03). The rest
   is done: named-group enumeration, network OCSP + CRL, weak/insecure cipher candidates (now
   per-probe toggles), UDP scan, timing templates, `--top-ports`; `-O` and raw SYN scans are
   rejected by policy, not deferred. **The v1 parity pass is complete (2026-09-12)** — nothing
   v1 had is missing, and the merge itself is done.

> **Host discovery is no longer nmap's gap (2026-07-29).** `xlogistx-scan` depends on
> **`xlogistx-net`**. An on-link CIDR goes through **`HostScanner.sweep()`** — the module's
> purpose-built range sweep (ARP + ICMP per host, its own tuned pacing); everything else
> (hostnames, off-link IPs, dash-ranges) takes a per-host path of TCP-ping + `ping` + `resolve`.
> Either way a scan reports the remote **MAC address**, which no JDK API can provide and which
> `HostReport.mac` had declared but never populated. `-PR` is ARP-only, `-PE` ICMP-only. Verified
> on a live `/24`: 254 targets, 22 up, all with MACs, in **1.6 s**.
>
> The lesson worth keeping: hand-rolling that sweep out of per-host `resolve`/`ping` calls cost
> **55 s** for the same result. When `xlogistx-net` offers a primitive, use it rather than
> rebuilding it from its lower-level calls.
>
> Related: the executor and scheduler are **injected everywhere** (taken from the `NIOSocket`, or
> passed explicitly); only the CLI `main` methods and `Checker.checkQDZDirect` name
> `TaskUtil.default*`. The REST `/check-qdz` endpoint is fully async and has no blocking call.
