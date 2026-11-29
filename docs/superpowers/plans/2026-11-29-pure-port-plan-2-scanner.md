# dnstwist-rust Pure Port, Plan 2: Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add upstream dnstwist's live scanning to the single-path port:
- DNS (A, AAAA, NS, MX);
- registration data (RDAP first, WHOIS fallback);
- GeoIP;
- HTTP and SMTP banners;
- mxcheck.

It comes as a cancellable, streaming library `Scanner` plus `run(Options)`. The CLI's `cli`, `csv` and `json` formats then work end to end, byte-identical to upstream given the same network answers.

**Architecture:** One `scanner/` module tree, mirroring dnstwist.py's `Scanner`, `Whois` and `geoip` classes. The pieces:
- **DNS:** a branch-for-branch port of dnspython 2.9.2's resolver state machine. It sits over `hickory-proto` for wire encoding and decoding, with our own dnspython-compatible rrset handling and text rendering.
- **Parity testing:** scripted fake servers (DNS over UDP and TCP, WHOIS, HTTP, SMTP), described by shared JSON scenario files, drive both upstream's real `Scanner` and the Rust `Scanner`. Upstream's outputs become golden fixtures.
- **Validation** moves out of `cli/` so that `run(Options)` and the CLI share it.

**Tech Stack:**
- Rust 1.89, edition 2024. No async runtime anywhere.
- New runtime crates:
  - `hickory-proto` (wire encode and decode only; default features off);
  - `ureq` 3.x with rustls (blocking HTTPS for RDAP and DoH);
  - `serde_json` (RDAP JSON);
  - `maxminddb` (database loaded once per run; no `mmap`, ruling R12);
  - `getrandom` (query IDs and nameserver shuffle);
  - `signal-hook` (CLI only);
  - `serde`, optional, behind feature `serde`.
- Python 3.12.16 with the pinned venv, for fixtures only.

**Spec:** `docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md` (Behaviour: DNS, connection addresses, registration, GeoIP, banners and mxcheck, Config, Threads; deviations; Improvements). Plan 1: `docs/superpowers/plans/2026-11-29-pure-port-plan-1-offline-core.md` (merged).

## Global Constraints

- Upstream reference: dnstwist `341395377f40761fe4152f43fd18eea757b6069a`, Scanner L899-1168, `run()` L1250-1626, `Whois` L193-271, `_debug` L48-53, tunables L143-153. The full-install venv pins dnspython 2.9.2, geoip2 5.4.0 and maxminddb 3.3.0, under Python 3.12.16, **without** the `doh` extra (`httpx2`, `h2`).
- No async runtime inside the library. The API is blocking and owns its threads. It is cancellable and re-entrant, with no global mutable state: the WHOIS cache, the RDAP bootstrap and the GeoIP reader are per run.
- Library code never prints. Only `src/main.rs` and `src/cli/` write to stdout and stderr. Debug messages reach the CLI through a callback.
- **Tunables** are parsed as L143-153 does: Python `float()`/`int()` semantics, with fallback to the default on a parse error. Defaults are `REQUEST_TIMEOUT_DNS`=2.5, `REQUEST_RETRIES_DNS`=2, `REQUEST_TIMEOUT_HTTP`=5, `REQUEST_TIMEOUT_SMTP`=5 and `WEBDRIVER_PAGELOAD_TIMEOUT`=12.0. Library callers can override them per call.
- **Deviations used here** (spec numbering): 1, 4, 6, 7, 9, 11, 13, 15, plus these new ones, added to the spec in Task 2 (16), Task 5 (20) and Task 12 (17-19):
  - **16.** DoH nameservers work as in dnspython 2.9.2 *with* its `doh` extra (`httpx2`, `h2`) installed: POST `application/dns-message` carrying the attempt's random query ID (only dnspython's HTTP/3 and QUIC paths reset it to 0). Error mapping follows `_Resolution.query_result`: `FormError`, `EOFError`, `OSError` and `NotImplementedError` remove the server, while other errors keep it; in particular a non-2xx HTTP status (which raises `ValueError`) keeps the server. The ureq client's inherent request-shape differences: HTTP/1.1 only (no h2), its own User-Agent, no Accept-Encoding, the DoH URL host resolved via the system resolver (getaddrinfo) rather than a fresh dnspython Resolver, and a 65535-byte response body cap (larger → `FormError`). The pinned full install lacks `httpx2`/`h2`, so upstream DoH never answers.
  - **17.** When `dns_mx[0]` is `''` (null MX `0 .`), the SMTP banner and mxcheck are skipped. Upstream's `connect(('', 25))` reaches the *local* host and reports the local mail server as the candidate's.
  - **18.** When no nameservers are configured (empty or missing `/etc/resolv.conf` and no `--nameservers`), the scan fails with an error. Upstream workers die with `NoResolverConfiguration` and the main loop spins forever.
  - **19.** `DEBUG` output text differs. Upstream prints `<file>:<line> <msg>`; the port prints `dnstwist-rust: <msg>`. Non-finite or negative timeout tunables fall back to the defaults instead of crashing later.
  - **20. DNS health handling**, on by default; `--strict-parity` and `ScanOptions::strict_parity` turn it off. Full design in Task 5.
    - **Suspect, then probe.** 3 consecutive attempt timeouts make a resolver *suspect* (still used), which triggers a probe: a liveness check (`. NS`), then a recursion check (`<random>.<origin tld> A`, uncacheable). Only a failed probe marks it down. Clusters of SERVFAIL rows trigger the same recursion check.
    - **Down resolvers and outages.** Down resolvers are skipped at the start of each resolution, and re-probed with backoff. If all are down, workers pause. Rows tied to a failed probe are re-queued once.
    - **Budget.** A cumulative outage budget (default 60 s; hidden flag `--dns-outage-budget SECONDS`) stops the scan; unfinished rows get `NotScanned`.
    - **Per-row status.** `DnsStatus` is set per row. JSON and CSV include it only with `--dns-status`.
    - **CLI.** stderr warnings, and exit 1 when the outage budget was exceeded or a SERVFAIL outage persisted.
    - **Parity.** With healthy DNS, rows and output are byte-identical to upstream, including bursts of dead candidate domains, which stay `Timeout` exactly as upstream leaves them.
  - **21.** **SSRF guard** (like deviation 17, it also stops the scanner reporting its own host's services as the candidate's). A candidate's A and MX records are attacker-controlled and can point at loopback, private or metadata addresses, so the HTTP banner, SMTP banner and mxcheck connections (and, in Plan 3, page fetches) refuse any non-public target address after resolution and before connecting: unspecified, loopback (127/8, ::1), RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT 100.64/10, link-local (169.254/16 including 169.254.169.254, fe80::/10), unique-local fc00::/7, multicast (224/4, ff00::/8), broadcast, "this network" 0/8, documentation (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32), benchmarking 198.18/15, reserved 240/4, and the IPv4-mapped and IPv4-compatible IPv6 forms of those. A refused connection behaves like an unreachable host: the field is left absent. Opt out with `ScanOptions::allow_private_targets` (hidden CLI flag `--allow-private-targets`). It is independent of `--strict-parity`, which does not re-enable private targets. DNS resolvers are user-configured and not subject to it. Connections also follow upstream's `AF_INET` `connect`: only the first IPv4 address the system resolver returns is tried.
- No hard-wired Google DNS. HTTP and SMTP connections follow upstream: `_banner_http` connects to `dns_a[0]`:80, and SMTP connects by MX hostname over IPv4 through the system resolver.
- **Tests:**
  - Network-touching tests use only local fakes on 127.0.0.1 through a **default-deny** connect map. No test may reach a real third party: no IANA bootstrap fetch, no WHOIS hostname resolution, no GitHub fetch at test time.
  - Golden fixtures stay byte-identical.
  - Every task ends with `cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked` green.

## Review Focus

These five input classes are most likely to bite users. Each is pinned by a test in the task listed.

1. **A resolver that never answers, sends ICMP unreachable, or drips bytes:**
   - unreachable and silent servers yield a timeout and the field is absent, never `!ServFail`;
   - a byte-dripping server is cut off by the deviation-4 ceiling;
   - other domains are unaffected.

   Task 2 and Task 3.
2. **SERVFAIL or REFUSED from every resolver, and CNAME loops or chains of 16 or more CNAMEs:** `!ServFail` appears exactly where upstream puts it (NoNameservers). Task 3.
3. **Duplicate records and multiple RRsets in one answer,** with or without `-a`: deduplicated and merged as dnspython does. Task 2.
4. **Hostile banner, WHOIS and SMTP servers:**
   - a 1 MB or no-newline reply;
   - non-UTF-8 bytes;
   - an SMTP server that greets and then stalls;
   - a null MX.

   Each is bounded by single reads as upstream does, nothing panics, and deviations 4 and 17 apply. Task 6 and Task 7.
5. **Ctrl-C mid-scan:** stderr shows `\nstopping threads... \nKeyboardInterrupt\n` (no "stopping" line before workers start), there is no result output, the process dies by SIGINT within 1 s, and `-o` files are left as upstream leaves them. Task 10.

---

## File Structure

```
src/scanner/mod.rs           Scanner: pool, queue, per-domain pipeline, streaming, cancel, progress, debug callback
src/scanner/options.rs       ScanOptions, Tunables, TestHooks (#[doc(hidden)])
src/scanner/dns/wire.rs      hickory-proto adapters; rrset merge/dedup; to_text like dnspython (Name, rdata)
src/scanner/dns/transport.rs UDP (unconnected, ignore-errors), TCP (2-byte framing), DoH (deviation 16)
src/scanner/dns/resolver.rs  port of dnspython 2.9.2 Resolver.resolve / _Resolution / Answer / resolve_chaining; resolv.conf
src/scanner/banner.rs        _banner_http, _banner_smtp, _mxcheck (deviations 11, 17)
src/scanner/geoip.rs         country_by_addr over maxminddb (loaded once per run)
src/scanner/registration.rs  RDAP (bootstrap per run) then Whois port; Python strptime subset
src/scanner/health.rs        resolver health: control probes, circuit breakers, pause/requeue, DnsStatus (deviation 20)
tools/live_compare.py        opt-in side-by-side Rust vs upstream on user-chosen, authorised domains (never in CI)
src/scanner/net.rs           connect helper honouring TestHooks.connect_map; sliced waits honouring CancelToken
src/run.rs                   Options, validate_pre_output / validate_post_output, run(), Error
src/cli/mod.rs               scan path, progress/banner output, signals, DEBUG, -w/-g/-b/-m
tools/reference/scenarios/*.json   scripted network scenarios (shared by Python and Rust)
tools/reference/fakes.py     Python fake DNS/WHOIS/HTTP/SMTP servers
tools/reference/golden.py    (extend) capture upstream scans → tests/golden/scan/
tests/support/fakes.rs       Rust fake servers reading the same scenario files (DNS, WHOIS, HTTP, SMTP, RDAP)
tests/data/GeoIP2-Country-Test.mmdb, GeoIP2-City-Test.mmdb   vendored once (Task 7)
tests/golden_scan.rs, tests/dns_wire.rs, tests/dns_resolver.rs, tests/registration.rs, tests/run_api.rs
```

**Salvage source,** read-only, on branch `dnstwist-expanded-offline-wip` (commit 8a7cb89):
- `src/lookup/dns.rs`: hickory-proto usage, TCP framing, DoH request shape and bounded reads. Its UDP socket handling must change (Task 2), and its built-in UDP→TCP fallback is replaced by the resolver's.
- `src/lookup.rs`: `rdap_response`, `fetch_registration`, bootstrap handling. The hard-coded `data.iana.org` URL must become injectable.

Do **not** salvage `src/lookup/banner.rs`.

---

### Task 1: Scenario format, fake servers and upstream scan fixtures

**Files:** Create `tools/reference/fakes.py`, `tools/reference/scenarios/*.json` and `tests/golden/scan/*.json`. Modify `tools/reference/golden.py`.

**Interfaces — Produces:**
- **Scenario JSON:**
  ```
  {"name", "origin": "<url domain>", "rows": [{"fuzzer": str, "domain": str}],
   "dns_servers": [ {"<qname> <TYPE>": {"rcode": "NOERROR"|"NXDOMAIN"|"SERVFAIL"|"REFUSED"|"YXDOMAIN",
                                         "answer": [rr text], "authority": [rr text],
                                         "delay_ms": int, "truncate": bool, "drop": bool}} ],
   "whois": {"<server> <query>": str},
   "connect": {"<host>:<port>": {"kind": "http"|"smtp"|"whois", "...": "per kind"}},
   "geoip_db": null | "country" | "city",
   "options": {"banners", "mxcheck", "whois", "geoip", "registered", "unregistered", "all": bool,
               "format": "json"|"csv"|"cli"}}
  ```
  - Each entry in `dns_servers` is its own fake server.
  - Unknown DNS questions get NXDOMAIN.
  - An `http` endpoint has `"response"` (latin-1 bytes).
  - An `smtp` endpoint has `"greeting"`, `"replies": [str]` and `"stall_after": int|null`.
- **Fixture `tests/golden/scan/<name>.json`:**
  `{"scenario": "<name>", "rows": [upstream dicts after permutations()+whois], "output": "<Format text>"}`.

- [ ] **Step 1: Write `fakes.py`.** One DNS server (UDP and TCP) per `dns_servers` entry, using dnspython `make_response`. WHOIS, HTTP and SMTP servers run per `connect` endpoint. The WHOIS server replies with the text keyed by `(its configured server name, the query line)`, then **closes**.
- [ ] **Step 2: Extend `golden.py` with `capture_scan(scenario)`.**
  - Build `Permutation`s from `scenario.rows` and run upstream's `Scanner` and `run()` steps directly (L1497-1604), with `url = UrlParser(origin)` and `threads=1`.
  - Patch `dnstwist.Resolver` to a subclass that calls `Resolver.__init__(self, configure=False)` and sets `nameservers=['127.0.0.1', …]` and `nameserver_ports={'127.0.0.1': p, …}`. Use distinct loopback ports; use only order-independent multi-server scenarios, since Python's `random.shuffle` can't be matched.
  - Patch `socket.socket.connect` to map `(host, port)` through `scenario.connect`, resolving WHOIS server names and MX hostnames by name. Raise `ConnectionRefusedError` for anything unmapped (default deny).
  - Set `M.REQUEST_TIMEOUT_DNS=0.3` and `M.REQUEST_TIMEOUT_SMTP=0.5`, and record these in the fixture as `"tunables"`.
  - Reset `dnstwist.Whois.WHOIS_TLD` to a pristine copy per scenario.
  - Patch `M.GEOLITE2_MMDB` and rebuild the `geoip` class per `geoip_db`, using the vendored test DBs from Task 7. GeoIP scenarios are captured in Task 7.
  - Use `PYTHONHASHSEED=0`.
- [ ] **Step 3: Write at least these scenarios:**
  - `basic`: 3 resolving names plus 2 NXDOMAIN names.
  - `servfail_all`, `refused_all`.
  - `cname_chain`, `cname_dangling`, `cname_loop`, `cname_17_hops`.
  - `truncated_udp`: TC set, so the answer comes over TCP.
  - `timeout_one_type`: AAAA dropped.
  - `duplicate_rrsets`: repeated and split A RRsets, also with `all`.
  - `null_mx`, `null_mx_banners`: the latter is the Rust fixture per deviation 17 — golden.py writes `rows_expected_rust` without the banner and spy fields.
  - `mx_sorting`.
  - `banners`, `banner_hostile`.
  - `mxcheck_accept`, `mxcheck_reject_rcpt` (`rows_expected_rust` drops `mx_spy` per deviation 11), `mxcheck_origin_skipped`.
  - `whois_basic`, `whois_referral`, `whois_dates`.
  - `filters_registered`, `filters_unregistered`, `all_records`.
  - `format_csv`, `format_cli`.
- [ ] **Step 4: Run** `golden.py --scan-only` twice. Expected: byte-identical `tests/golden/scan/`, and no connection outside 127.0.0.1 (the connect patch logs and asserts this).
- [ ] **Step 5: Commit** with the message `test: scripted fake servers and upstream scan fixtures`.

---

### Task 2: DNS wire format and transports

**Files:** Create `src/scanner/dns/{mod.rs,wire.rs,transport.rs}` and `src/scanner/net.rs`; Test `tests/dns_wire.rs` and `tests/support/fakes.rs` (DNS part). Modify the spec (add deviation 16) and `Cargo.toml`.

**Interfaces — Produces:**
- `pub(crate) fn name_to_text(labels: &[&[u8]], omit_final_dot: bool) -> String`: dnspython `Name.to_text`. It escapes `.` `\` `"` `(` `)` `;` `@` `$` with a backslash and renders bytes outside 0x21-0x7e as `\DDD`. This is the single escape point for server-supplied names.
- `pub(crate) fn rdata_to_text(rd: &hickory_proto::rr::RData) -> String`: dnspython `str(rdata)` for A, AAAA (dnspython IPv6 text, e.g. `::ffff:1.2.3.4`, `::1.2.3.4`), NS, MX (`"10 mx.x.test."`) and CNAME.
- `pub(crate) fn merge_rrsets(records) -> Vec<RRset>`: groups by case-insensitive owner, type and class, and deduplicates rdata within an rrset, as dnspython message parsing does.
- `pub(crate) enum NsAddr { Udp(SocketAddr), Doh(String) }`.
- `pub(crate) fn exchange(ns: &NsAddr, query: &Message, tcp: bool, timeout: Duration, cancel: &CancelToken) -> Result<Message, TransportError>`, with `#[derive(Debug)] TransportError { Timeout, Truncated, Os(io::ErrorKind), Eof, FormError, NotImplemented, Http(u16), Cancelled }`.
- `net.rs`: `pub(crate) fn connect(host: &str, port: u16, timeout: Duration, hooks: &TestHooks) -> io::Result<TcpStream>` and `pub(crate) fn wait_slices(...)`. Every blocking wait is cut into slices of 100 ms or less, checking the cancel token.

- [ ] **Step 1: Write failing tests:**
  - `name_to_text` on `a\x00b.test` gives `a\000b.test.`, and on `a.b` inside one label gives `a\.b.`;
  - AAAA text matches dnspython for `::ffff:1.2.3.4`, `2001:db8::1` and `::1.2.3.4` (values recorded from the venv into the test);
  - `merge_rrsets` on two A RRsets for `X.test.`/`x.test.` with a repeated `1.2.3.4` gives one rrset `[1.2.3.4, 5.6.7.8]`;
  - **UDP:** a closed port (ICMP unreachable) gives `Timeout`, **not** `Os`. A datagram from the wrong source, a malformed packet, or a mismatched ID or question is ignored until the matching reply. A matching reply with TC gives `Truncated`.
  - **TCP:** framing round-trips. A mismatched ID gives `FormError`.
  - **DoH:** a POST to a local HTTP fake has `content-type: application/dns-message` and the attempt's random ID (echoed by the accepted reply), matching the request shape in dnspython's `https()`. Non-2xx gives `Http(code)`.
  - cancel during a 2 s silent wait returns `Cancelled` within 200 ms;
  - a byte-dripping TCP server is cut off at 4× the timeout.
- [ ] **Step 2: Run** `cargo test --test dns_wire`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Use hickory-proto for encode and decode only.
  - **UDP:** an unconnected socket (`send_to`/`recv_from`), filtering on source address and ignoring errors, per dnspython `query.receive_udp(ignore_errors=True, ignore_unexpected=True)`. Check TC on the raw header before the full parse.
  - **TCP and DoH:** reuse the 8a7cb89 `src/lookup/dns.rs` request shapes and bounded reads. Remove its internal UDP→TCP fallback.
  - IDs come from `getrandom`.
  - Add deviation 16, with the error mapping from Global Constraints, to the spec.
- [ ] **Step 4: Run** `cargo test --test dns_wire`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(dns): wire adapters, dnspython text rendering, UDP/TCP/DoH transports`.

---

### Task 3: Resolver (dnspython 2.9.2 port)

**Files:** Create `src/scanner/dns/resolver.rs`; Test `tests/dns_resolver.rs`.

**Interfaces — Consumes:** Task 2. **Produces:**
- `pub(crate) struct Resolver { nameservers: Vec<NsAddr>, timeout: Duration, lifetime: Duration, rotate: bool, edns_payload: u16, shuffle_seed: Option<u64> }`, with:
  - `Resolver::from_system() -> Result<Resolver, ScanError>`, which ports dnspython `read_resolv_conf` for `nameserver`, `domain`, `search` and `options rotate|timeout:N|edns0`. dnspython has **no** `attempts` option. `search` is then cleared, and empty or missing nameservers give `ScanError::NoResolvers` (deviation 18).
  - `Resolver::with_nameservers(Vec<NsAddr>)`, built like `Resolver(configure=False)`.
  - Then upstream's settings: `lifetime = timeout × retries`, EDNS on with payload 1232 and flags 0, and `rotate = true`.
- `pub(crate) fn resolve(&self, qname: &str, rdtype: RType, cancel: &CancelToken) -> Result<Answer, ResolveError>`, with `ResolveError { NxDomain, NoAnswer, NoNameservers, LifetimeTimeout, YxDomain, Cancelled }`.
- `pub(crate) fn answer_to_list(a: &Answer) -> Vec<String>`: upstream L1031, `sorted(str(x).split(' ')[-1].rstrip('.'))`.

- [ ] **Step 1: Write failing tests** against fake DNS servers, asserting exact results:
  - SERVFAIL removes the server (`retry_servfail=False`), and all-SERVFAIL gives `NoNameservers`. REFUSED behaves the same.
  - A YXDOMAIN rcode gives `YxDomain`.
  - A silent server, then a good one, succeeds. All silent gives `LifetimeTimeout` within `lifetime + 4×timeout`.
  - The backoff between rounds starts at 0.1 s and doubles up to 2 s.
  - Truncation retries over TCP. A TCP truncation removes the server.
  - `OSError`, `EOF`, `FormError` or `NotImplemented` from the transport removes the server. `Http(_)` keeps it (deviation 16).
  - A CNAME chain answers. A dangling chain gives `NoAnswer`. A loop, or a chain of 16 or more CNAMEs (even when the final record is present; pinned by the `cname_17_hops` scenario: 15 answers, 16 and 17 give `!ServFail`), makes `resolve_chaining` raise `ChainTooLong` (MAX_CHAIN=16), which removes the server, so a single server gives `NoNameservers`.
  - `rotate` shuffles per resolution, made deterministic with `shuffle_seed`.
  - `answer_to_list` on MX `["20 b.", "10 a.", "0 ."]` gives `["", "a", "b"]`.
  - Cancel mid-resolution gives `Cancelled` within 200 ms.
  - `from_system` on an empty resolv.conf gives `NoResolvers`.
- [ ] **Step 2: Run** `cargo test --test dns_resolver`. Expected: FAIL.
- [ ] **Step 3: Implement** by porting, branch for branch, from the venv's dnspython 2.9.2:
  - `Resolver.resolve` (the per-attempt timeout is `min(timeout, remaining lifetime)`);
  - `_Resolution.next_request`, `next_nameserver` and `query_result`;
  - `Answer.__init__`;
  - `message.resolve_chaining`.
- [ ] **Step 4: Run** `cargo test --test dns_resolver`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(dns): port dnspython 2.9.2 resolver semantics`.

---

### Task 4: Scanner pipeline (DNS fields, GeoIP step, pool, streaming, cancellation)

**Files:** Create `src/scanner/{mod.rs,options.rs}`; Modify `src/lib.rs`; Test `tests/golden_scan.rs` (DNS scenarios).

**Interfaces — Consumes:** Tasks 2-3, plus `Permutation`, `Url` and `Fuzzer::into_domains` from Plan 1. **Produces:**
- `#[non_exhaustive] pub struct ScanOptions { pub threads: usize, pub nameservers: Vec<String>, pub geoip: Option<PathBuf>, pub banners: bool, pub mxcheck: bool, pub useragent: String, pub tunables: Tunables, #[doc(hidden)] pub test_hooks: TestHooks }`. `ScanOptions::default()` and `ScanOptions::from_env()`.
- `#[non_exhaustive] pub struct Tunables { pub dns_timeout: f64, pub dns_retries: i64, pub http_timeout: f64, pub smtp_timeout: f64 }` (seconds, as Python). `Tunables::from_env()` follows L143-153. Converting to `Duration` clamps non-finite or negative values to the defaults (deviation 19); never call `from_secs_f64` on raw input.
- `pub struct CancelToken` (`Clone + Send + Sync`, `new()`, `cancel()`, `is_cancelled()`).
- `pub struct Progress { pub total: usize, pub completed: usize, pub found: usize }`.
- `pub struct Scanner`, with:
  - `Scanner::new(options: ScanOptions, origin: &Url) -> Result<Scanner, ScanError>`, which builds the resolver and opens GeoIP;
  - `scan(&self, rows: &mut [Permutation], cancel: &CancelToken, hooks: ScanCallbacks<'_>) -> ScanReport`, where `#[non_exhaustive] pub struct ScanReport { pub timeouts: usize, pub not_scanned: usize, pub outage_exceeded: bool, pub servfail_outage: bool }`. Task 4 fills `timeouts` only; Task 5 fills the rest;
  - `pub struct ScanCallbacks<'a> { pub on_row: Option<&'a mut (dyn FnMut(&Permutation) + Send)>, pub on_progress: Option<&'a mut (dyn FnMut(Progress) + Send)>, pub on_debug: Option<&'a (dyn Fn(&str) + Sync)> }`.
- `#[non_exhaustive] pub enum ScanError { NoResolvers, InvalidNameserver(String), GeoipDatabase(String) }`.
- `#[doc(hidden)] pub struct TestHooks { pub dns_servers: Vec<SocketAddr>, pub connect_map: Option<Vec<((String, u16), SocketAddr)>>, pub rdap_bootstrap_url: Option<String>, pub shuffle_seed: Option<u64> }`.
  - A non-empty `dns_servers` overrides the resolver: no `from_system`.
  - When `connect_map` is `Some`, every outbound TCP connection must match it or is refused (default deny).

- [ ] **Step 1: Write failing tests:**
  - `dns_scenarios_match_upstream`: for each DNS-only scenario, apply the fixture's tunables and hooks, run `Scanner` with threads 1 and 8, then `permutations(…)` with the scenario filters, then `Format`. The rows and output equal the fixture.
  - `one_domain_failure_does_not_abort`: a panic injected for one domain (via a `cfg(test)` hook) leaves all other rows filled (deviation 1).
  - `cancel_stops_promptly`: cancel after the first `on_row`; `scan` returns within 1 s.
  - `streaming_fires_per_row`.
  - `debug_callback_receives_dns_errors`.
- [ ] **Step 2: Run** `cargo test --test golden_scan`. Expected: FAIL.
- [ ] **Step 3: Implement the per-domain pipeline** exactly as L1036-1123:
  - NS first; then, unless NXDOMAIN, A and AAAA, queried **concurrently** (the spec's speed improvement); then MX only if NS answered.
  - `NoNameservers` gives `['!ServFail']`. Other errors leave the field absent and go to `on_debug`.
  - Then mxcheck and banners (hooks for Task 6).
  - Leave a `ResolverPool` seam (resolver choice plus timeout reporting) for Task 5's health layer.
  - Then **GeoIP**: when `dns_a` answered, `country(dns_a[0])` gives `geoip`, and lookup errors are skipped. GeoIP sits after mxcheck and before banners, per L1107-1116.
  - The worker pool uses `std::thread::scope` with a shared atomic job index and a resolver per worker. Panics are caught per domain.
- [ ] **Step 4: Run** `cargo test --test golden_scan`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): worker pool with upstream DNS pipeline, streaming and cancellation`.

---

### Task 5: DNS health handling (deviation 20)

**Files:** Create `src/scanner/health.rs`; Modify `src/scanner/{mod.rs,options.rs}`, `src/scanner/dns/resolver.rs` (attempt reporting), `src/fuzzer/permutation.rs` (status field), `src/format.rs` (opt-in status) and the spec (deviation 20). Test `tests/dns_health.rs`.

**Terms:**
- **Resolver** here means one `NsAddr` (a configured nameserver), not the per-worker `Resolver` struct.
- An **attempt** is one exchange with one `NsAddr`.

**Interfaces — Consumes:** Task 3, Task 4 (`ResolverPool` seam, `ScanReport`). **Produces:**
- `#[non_exhaustive] pub enum DnsStatus { Resolved, NxDomain, NoData, Timeout, ServFail, NotScanned }`.
  - **Precedence** when record types disagree: `Resolved` > `NxDomain` > `NoData` > `Timeout` > `ServFail`.
  - `Resolved` means any `dns_*` field holds a real answer.
  - `NoData` means only NoAnswer or YXDOMAIN.
  - `NotScanned` means the row never finished, because of an outage or the budget.
- On `Permutation`: `pub dns_status: Option<DnsStatus>`, with `#[cfg_attr(feature = "serde", serde(skip))]`. Golden and fixture comparisons ignore it. `Format` prints it only when enabled.
- `Format::with_dns_status(self, on: bool) -> Self`. In JSON the key is `dns_status` with snake_case values, omitted when `None`. In CSV it is a column in sorted key order, empty when `None`.
- `ScanOptions`: `pub strict_parity: bool` (default false) and `pub dns_outage_budget: Duration` (default 60 s).
- `ScanReport` (defined in Task 4, filled here): `{ pub timeouts: usize, pub not_scanned: usize, pub outage_exceeded: bool, pub servfail_outage: bool }`. `Scanner::scan` returns it, and breakers live **per scan call**, so the scanner stays re-entrant.
- `Progress` gains `pub paused: bool`.
- The resolver seam reports each attempt as `(NsAddr, AttemptOutcome::{Answered, Timeout, Error})` to the health layer.

**Design:**
1. **Suspect, not down.** 3 consecutive attempt timeouts on a resolver mark it `Suspect`. It **stays in use**, and one shared probe starts for it; there is never more than one probe per resolver.
2. **Probe**, in two steps. Both go only to that resolver, and their timeout is `dns_timeout`.
   - **Liveness:** `. NS`. Any parseable reply counts.
   - **Recursion:** `<random 16-hex label>.<origin's tld from domain_tld> A`. NOERROR or NXDOMAIN passes; timeout, SERVFAIL or REFUSED fails. The name can't be cached and only reaches registry servers the scan already queries.
   - For DoH, a non-200 HTTP status fails.
   - Pass: back to `Healthy`, and the counters reset. Fail: `Down`.
3. **Down resolvers** are filtered out **only when a resolution starts**, never mid-resolution. Resolvers are never removed from an in-flight `_Resolution`, so no `NoNameservers`/`!ServFail` is created by health logic. When nothing is down, the filtered list is identical to the full one, with the same RNG draw (`shuffle_seed`).
   - A `Down` resolver is re-probed with backoff (1, 2, 4 … 30 s) and returns to `Healthy` on a pass.
4. **Pause.** When every resolver is `Down`, workers block at the seam on a condvar, waiting with `wait_timeout` in slices of 100 ms or less that also check the cancel token. `Progress.paused` is true meanwhile.
5. **Re-queue.** A row whose timeout or `NoNameservers` came from attempts against a resolver whose **probe then failed** is re-queued once. Every other row is final and keeps upstream's result.
   - On retry, `dns_*` fields are cleared and the domain is scanned from scratch.
   - A second failure gives `NotScanned`, with `dns_*` fields cleared.
6. **SERVFAIL outages.** When 5 consecutive rows end in only `!ServFail` markers, run the recursion probe on each resolver. A failure counts exactly like a failed timeout probe: the resolver goes `Down` and those rows are re-queued. It also sets `servfail_outage` while unresolved at the end.
7. **Budget.** It is cumulative per scan: the total time during which every resolver was `Down`, so a flapping resolver can't reset it. When it is exceeded, unscanned and re-queued rows become `NotScanned`, `outage_exceeded` is set, and the scan returns.
8. **Termination.** A worker exits only when the job index is exhausted, the retry list is empty and no probe verdicts are pending. `on_row` fires once, when a row is final. `completed` counts each row once.
9. **Strict parity.** With `strict_parity`: no probes, no filtering, no pause, no re-queue, `dns_status` = `None`, and the report fields are counted but no behaviour changes.

- [ ] **Step 1: Write failing tests,** with `dns_timeout = 0.3 s`, a backoff scale hook so 1 s becomes 50 ms, and `down_after`/`up_after`/`servfail_after` controls added to the Rust DNS fakes:
  - `healthy_dns_is_byte_identical`: every Task 4 golden scenario with health on. Rows (ignoring `dns_status`) and `Format` output are identical, and `Progress.paused` is never true. No retry happens, even in `timeout_one_type`: the probes pass.
  - `burst_of_dead_domains_on_healthy_resolver`: 10 consecutive names are dropped, with the root and recursion probes answering. The resolver goes Suspect, then back to Healthy. No pause and no re-queue happen, the rows equal upstream's (`Timeout` status), and the output is identical to strict parity.
  - `cache_only_resolver_detected`: the resolver answers `. NS` but times out on uncached names, so it goes Down, the scan pauses, and the budget is exceeded. Rows are `NotScanned`, with no `Timeout` rows reported as unregistered.
  - `one_of_two_resolvers_down`: rows equal the upstream fixture, `Progress.paused` is never true, and wall time stays under 3× the healthy run.
  - `outage_then_recovery`: both resolvers go down for 1 s mid-scan, then recover. There is a pause, affected rows are re-queued once, and the final rows equal the no-outage run.
  - `outage_exceeds_budget`: budget 0.5 s, resolvers stay down. The rest are `NotScanned`, and the report has `outage_exceeded`.
  - `flapping_resolver_budget_is_cumulative`.
  - `servfail_outage`: a resolver starts returning SERVFAIL for everything after N queries. Recursion probes fail, rows are re-queued, and they end `NotScanned` or correct. No false `!ServFail` rows remain, and `servfail_outage` is set.
  - `no_false_servfail_from_breaker`: a resolver goes Down mid-resolution; no row gains `!ServFail` because of it.
  - `strict_parity_disables_everything`: the fake records zero probe queries, the rows equal upstream's plain behaviour, and `dns_status` is `None`.
  - `cancel_while_paused`: `scan` returns within 200 ms.
  - `dns_status_opt_in_format`: the key and column appear only when enabled; the default output is unchanged.
- [ ] **Step 2: Run** `cargo test --test dns_health`. Expected: FAIL.
- [ ] **Step 3: Implement `health.rs`** per the design above. Add deviation 20 to the spec, worded as in Global Constraints with the probe and status details.
- [ ] **Step 4: Run** `cargo test --test dns_health --test golden_scan --all-features`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): DNS health — suspect/probe/down, recursion check, pause/requeue, per-row status (deviation 20)`.

---

### Task 6: Banners and mxcheck

**Files:** Create `src/scanner/banner.rs`; Modify `src/scanner/mod.rs` and `tests/support/fakes.rs` (HTTP and SMTP fakes); Test `tests/golden_scan.rs`.

**Interfaces — Produces:** `pub(crate) fn banner_http(ip: IpAddr, vhost: &str, useragent: &str, cx: &NetCx) -> Option<String>`, `banner_smtp(mx: &str, cx) -> Option<String>`, and `mxcheck(mx: &str, from: &str, rcpt: &str, cx) -> bool`. `NetCx` bundles the tunables, hooks and cancel token.

- [ ] **Step 1: Write failing tests:**
  - `banners`, `banner_hostile` and `mxcheck_accept` equal their fixtures.
  - `mxcheck_reject_rcpt` and `null_mx_banners` equal `rows_expected_rust` (deviations 11 and 17).
  - `mxcheck_origin_skipped`.
  - `smtp_stall` returns false within `smtp_timeout × 4`.
  - A banner value containing `\x85` or ` ` is split like Python `splitlines()`.
- [ ] **Step 2: Run** `cargo test --test golden_scan`. Expected: FAIL.
- [ ] **Step 3: Implement per L921-985.** Use `crate::py::{lines, strip}` for all line splitting and stripping, and slice by code points.
  - **`banner_http`:** a single `recv(1024)` with a 2.0 s timeout; decode UTF-8 ignoring errors; take the first line whose lowercase starts with `server: `; return `field[8:]` unstripped.
  - **`banner_smtp`:** connect by MX hostname on port 25 (IPv4, system resolver; `connect_map` in tests); a single `recv(1024)` with a 2.0 s timeout; take the first line; if it starts with `220`, return `[4:].strip()`.
  - **`mxcheck`:** use upstream's command strings, with a complete SMTP response read per step and 2xx required before each command and after RCPT (deviation 11). Use the `smtp_timeout` per operation.
  - Skip both SMTP functions when `dns_mx[0] == ""` (deviation 17).
- [ ] **Step 4: Run** `cargo test --test golden_scan`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): HTTP/SMTP banners and mxcheck (deviations 11, 17)`.

---

### Task 7: Registration (RDAP first, WHOIS fallback) and GeoIP

**Files:** Create `src/scanner/{registration.rs,geoip.rs}` and `tests/data/GeoIP2-{Country,City}-Test.mmdb`. Modify `tests/support/fakes.rs` (WHOIS and RDAP fakes), `UPSTREAM-NOTICE.md` and `tools/reference/golden.py` (GeoIP scenarios). Test `tests/registration.rs` and `tests/golden_scan.rs`.

**Interfaces — Produces:**
- `pub struct Registration` with `Registration::new(tunables: &Tunables, suffixes: &SuffixList, hooks: &TestHooks) -> Self` and `lookup(&self, domain: &str, cancel: &CancelToken) -> (Option<String>, Option<String>)`, returning the registrar and the creation date as `%Y-%m-%d`.
- `pub fn fill_registration(rows: &mut [Permutation], reg: &Registration, cancel: &CancelToken, threads: usize)`. It covers registered rows only and queries `'.'.join(domain_tld_with(suffixes, d)[1:])`, so `--psl-file` applies.
- `pub(crate) struct GeoIp` with `open(path) -> Result<GeoIp, ScanError>` and `country(ip: Ipv4Addr) -> Option<String>`.
- `pub fn default_geoip_path() -> PathBuf`: `$GEOLITE2_MMDB`, else `GeoLite2-Country.mmdb` next to the executable.

- [ ] **Step 1: Vendor the MaxMind test databases.**
  - Fetch `GeoIP2-Country-Test.mmdb` and `GeoIP2-City-Test.mmdb` **once** from `github.com/maxmind/MaxMind-DB` at a pinned commit.
  - Commit them under `tests/data/`.
  - Record the commit, URL and licence in UPSTREAM-NOTICE.
  - Add the GeoIP scenarios to golden.py: `geoip_country`, and `geoip_city`, where upstream geoip2 `Reader.country()` raises TypeError on a City DB so there is no country. Regenerate.
- [ ] **Step 2: Write failing tests:**
  - `whois_basic`, `whois_referral` and `whois_dates` equal the upstream fixtures, with RDAP disabled: the bootstrap fake has no entry for the TLD.
  - `rdap_first`: the bootstrap and RDAP JSON fakes are served via `rdap_bootstrap_url`. The registrar is the `fn` of the `registrar`-role entity, the date comes from the `registration` event, and RDAP is preferred over WHOIS.
  - `rdap_failure_falls_back_to_whois`.
  - `whois_referral_cap_8`.
  - `strptime_subset`: each format in L218-221 parses like Python's `datetime.strptime`:
    - lenient digit counts;
    - case-insensitive C-locale `%a`/`%b`;
    - `%z`;
    - a failure gives `None`.
  - `geoip_country` and `geoip_city` equal their fixtures.
  - A missing database gives `ScanError::GeoipDatabase`.
  - `psl_file_changes_whois_query`.
- [ ] **Step 3: Run** `cargo test --test registration --test golden_scan`. Expected: FAIL.
- [ ] **Step 4: Implement.**
  - **RDAP:** salvage from 8a7cb89 `src/lookup.rs` with an injectable bootstrap URL (default `https://data.iana.org/rdap/dns.json`). Use `ureq` with rustls, a body cap, `http_timeout` and no redirects. Fetch the bootstrap once per `Registration`.
  - **WHOIS:** port L193-271 exactly, with the cache per `Registration` (not global) and referral recursion capped at 8 (deviation 7).
  - **GeoIP:** use `maxminddb::Reader::open_readfile` (ruling R12: not `open_mmap`). Return a country only for databases whose type contains `Country`; City gives `None`, mirroring geoip2. Return `country.names.en`, `.split(',')[0]`.
- [ ] **Step 5: Run** `cargo test --test registration --test golden_scan`. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): RDAP-first registration with WHOIS fallback; GeoIP`.

---

### Task 8: Library entry point `run(Options)`, shared validation and serde

**Files:** Create `src/run.rs`; Modify `src/lib.rs`, `src/cli/mod.rs` and `Cargo.toml` (feature `serde`); Test `tests/run_api.rs`.

**Interfaces — Produces:**
- `#[non_exhaustive] pub struct Options { pub domain: String, pub fuzzers: Option<String>, pub dictionary: Option<PathBuf>, pub tld: Option<PathBuf>, pub psl_file: Option<PathBuf>, pub registered: bool, pub unregistered: bool, pub all: bool, pub whois: bool, pub format: Option<String>, pub scan: ScanOptions }`, with `Options::new(domain)`.
- `pub fn validate_pre_output(o: &Options) -> Result<Prepared, Error>`. It runs every upstream check before the `-o` open (L1327-1405), with the messages moved from `cli::run_inner`. `Prepared` holds the parsed dictionaries and suffix list.
- `pub fn validate_post_output(o: &Options, p: Prepared) -> Result<Validated, Error>`. It covers the `--lsh-url` parse, the GeoIP DB open and the domain `Url::parse` (L1414-1453). The CLI performs the `-o` open between the two calls.
- `pub fn run(o: &Options, cancel: &CancelToken, cb: ScanCallbacks<'_>) -> Result<Vec<Permutation>, Error>`, which does:
  - both validation steps;
  - generate;
  - for `format == Some("list")`: return the generated rows sorted, with no scan (L1466-1470);
  - otherwise scan, then `permutations(registered, unregistered, all)`, then `fill_registration` if `whois`, then `sort_permutations` (deviation 10).
- `#[non_exhaustive] pub enum Error { Usage(String), Input(InputError), Scan(ScanError), Url(UrlError) }`, implementing Display and Error.
- With feature `serde`: `Permutation: Serialize`, skipping `None` fields, with upstream field names.

- [ ] **Step 1: Write failing tests:**
  - every `tests/golden/cli` usage-error case gives the same message through the two validate functions in sequence;
  - `run` on the `basic` scenario (hooks) returns the fixture rows;
  - `run` with `format: Some("list")` makes no network contact: the connect map is empty and the DNS hook points at a closed port;
  - `format: Some("xml")` gives `Error::Usage("invalid output format (choose from cli, csv, json, list)")`;
  - with `--features serde`, the `serde_json::Value` of the golden format rows equals the parsed `tests/golden/format/out.json`.
- [ ] **Step 2: Run** `cargo test --test run_api --all-features`. Expected: FAIL.
- [ ] **Step 3: Implement.** Move validation from `cli::run_inner` into the two functions. The CLI calls pre, opens `-o`, then calls post. CLI output stays byte-identical, which `golden_cli` guards.
- [ ] **Step 4: Run** `cargo test --locked --all-features`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat: run(Options); shared two-phase validation; optional serde`.

---

### Task 9: GeoIP and nameserver validation in the CLI path

**Files:** Modify `src/run.rs` and `src/cli/mod.rs`; Test `tests/golden_cli.rs`, adding cases to golden.py.

- [ ] **Step 1: Write failing tests,** with new cli fixtures from golden.py run against upstream:
  - `-g -f list x.com` with `GEOLITE2_MMDB` set to a missing file gives `missing geoip2 library or database file (check $GEOLITE2_MMDB environment variable)`, exit 2. With the vendored Country test DB, it succeeds.
  - `--nameservers 1.2.3.4,::1 -f list x.com` is accepted (deviation 13; hand-written expectation).
  - `--nameservers https://bad/dns-query -f list x.com` matches upstream.
- [ ] **Step 2: Run** `cargo test --test golden_cli`. Expected: FAIL.
- [ ] **Step 3: Implement.** Replace the Plan-1 `// Plan 2` stub with the database open in `validate_post_output`, at the L1446-1448 position.
- [ ] **Step 4: Run** `cargo test --test golden_cli`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(cli): GeoIP database validation and nameserver rules`.

---

### Task 10: CLI scan path: output, progress, signals, DEBUG

**Files:** Modify `src/cli/mod.rs` and `Cargo.toml` (feature `test-hooks`); Test `tests/golden_scan.rs` (CLI level) and `tests/bin_smoke.rs`.

- [ ] **Step 1: Write failing tests:**
  - `cli_scan_matches_upstream`: for `basic`, `format_csv`, `format_cli` and `filters_*`, run `cli::run` with hooks injected through `#[doc(hidden)] pub fn run_with_hooks(...)`, which the binary does not use. Stdout is not a TTY, so it equals the fixture output plus `\n`, and the exit code is 0.
  - Zero rows after filtering prints nothing.
  - `-o FILE` gives the same bytes in the file, with no banner, progress or ANSI anywhere: upstream's `p_cli` checks `isatty()` of the output stream after `-o` replaced stdout.
  - `bin_smoke.rs::sigint_stops`, with the binary built with feature `test-hooks`, which reads `DNSTWIST_RUST_TEST_HOOKS=<json>`:
    - the scenario's DNS drops everything; send SIGINT after 300 ms;
    - stderr ends with `\nstopping threads... \nKeyboardInterrupt\n`;
    - stdout has no result output;
    - `ExitStatusExt::signal() == Some(2)`, within 1 s;
    - the same for SIGTERM, which also dies by SIGINT, as upstream's handler re-raises KeyboardInterrupt (verify the recorded upstream status in golden.py and assert it);
    - SIGINT before the workers start prints no "stopping" line.
  - `DEBUG=1` prints `dnstwist-rust: <msg>` lines to stderr for DNS errors (deviation 19).
  - `--lsh` and `-p` print `error: LSH and pHash are not available yet\n` and exit 1 (interim until Plan 3).
  - **DNS health in the CLI (deviation 20):**
    - with a scenario where one name times out under a live resolver, stdout equals upstream and stderr gets `warning: 1 of N domains had DNS timeouts; results may be incomplete\n`;
    - with an outage past the budget, results print, stderr warns `warning: DNS resolvers unreachable; M of N domains not scanned\n`, and the exit code is 1;
    - `--strict-parity` suppresses both and behaves as upstream;
    - `--dns-status -f json` adds the `dns_status` key;
    - `--dns-outage-budget 5` is accepted and passed through;
    - `--dns-status` with `--strict-parity` gives the usage error `argument --dns-status cannot be used with --strict-parity`, exit 2;
    - `--dns-status` with `-f cli` or `-f list` is accepted and has no effect;
    - with health on, `-u` omits `NotScanned` rows. `Timeout` rows stay, as upstream lists them;
    - all three new flags are hidden from `--help` (help stays byte-identical) and parsed with exact match only, like `--psl-file`.
- [ ] **Step 2: Run** `cargo test --features test-hooks --test golden_scan --test bin_smoke`. Expected: FAIL.
- [ ] **Step 3: Implement per L1468-1626.**
  - Remove the Plan-1 "scanning is not available yet" path.
  - When `format == cli` and **the output stream** is a TTY, print to it:
    - the random-colour ASCII banner (L1476-1482);
    - `started N scanner threads`;
    - the progress line every 0.2 s (L1555-1565);
    - the WHOIS progress (L1589-1600);
    - trailing newlines exactly as upstream.
  - Print `Format::{csv,json,cli}` + `\n`. The cli style is TTY only when the output stream is a TTY.
  - Handle signals with `signal-hook`:
    - set the cancel token;
    - if workers have started, print `\nstopping threads... \n` to stderr;
    - print `KeyboardInterrupt\n`;
    - restore SIGINT's default action and re-raise SIGINT, so the process dies by signal 2 without waiting for workers to join.
  - Route `on_debug` to stderr only when `DEBUG` is set.
  - After the scan, print the deviation-20 warnings from the `ScanReport` to stderr. Set exit 1 when `outage_exceeded` or `servfail_outage`.
  - Wire the hidden `--strict-parity`, `--dns-status` and `--dns-outage-budget SECONDS` flags. The budget is a Python-float parse; invalid values give the usage error `argument --dns-outage-budget: invalid float value: 'X'`.
  - Read the `ScanReport` returned by `scan`.
- [ ] **Step 4: Run** the full suite, with and without `--features test-hooks`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(cli): scan output, progress, signals, DEBUG`.

---

### Task 11: Opt-in live comparison tool

**Files:** Create `tools/live_compare.py`.

- [ ] **Step 1: Write `tools/live_compare.py --upstream DEST --binary PATH --i-am-authorized [--nameservers LIST] [--threads N≤4] [--with-banners] [--with-mxcheck] [--with-whois] DOMAIN [DOMAIN...]`.**
  - **Authorisation.** `--i-am-authorized` is a boolean. Without it the tool exits 2. Its help says that every candidate is a third-party domain. Only DNS lookups happen by default.
    - `--with-banners` sends HTTP and SMTP connects to candidates' servers.
    - `--with-mxcheck` sends SMTP envelopes to strangers' mail servers.
    - `--with-whois` sends registry queries, which are rate-limited.

    Each is off unless given. `--lsh` and `-p` are not offered. `-f` and `-o` are fixed by the tool and never passed through.
  - **Running.** Both tools get identical args, the same `--nameservers` (default: the system resolvers), `-f json` and `-t` capped at 4. The Rust binary also gets `--strict-parity`. Run order alternates per domain, and each pair is run twice to estimate noise.
  - **Comparison:**
    - rows are sorted by domain;
    - DNS fields are compared both as sorted lists (which catches `[0]`-order bugs) and as sets;
    - rows or fields that differ between the two runs of the *same* tool are reported as `unstable`, not as mismatches;
    - fields that differ by design are ignored: `whois_*` (deviation 6), `mx_spy` (deviation 11) and `dns_status`;
    - every string in the summary is printed with `repr` so terminal escapes can't get through.
  - The tool is never run by `cargo test` or CI.
- [ ] **Step 2: Verify** `--help`, refusal without `--i-am-authorized` (exit 2), and rejection of `-f`/`-o` passthrough. There is no live run in this task.
- [ ] **Step 3: Commit** with the message `tools: opt-in live Rust-vs-upstream comparison`.

---

### Task 12: Docs, spec and parity sweep

**Files:** Modify `README.md`, the spec (deviations 17-19 and Plan 2 status) and `UPSTREAM-NOTICE.md` (salvaged-code provenance).

- [ ] **Step 1: Update the docs.**
  - Add deviations 17-19 to the spec and README. Deviation 16 was added in Task 2 and deviation 20 in Task 5; copy both into the README.
  - Document `--strict-parity`, `--dns-status`, `DnsStatus`, `ScanReport` and the DNS health behaviour, including exit 1 when the outage budget is exceeded.
  - Document `tools/live_compare.py` and its authorisation requirement.
  - Update the README's current state: everything except LSH/pHash is now live.
  - Document `run(Options)`, `Scanner`, `ScanCallbacks` (streaming, progress, debug), `CancelToken`, the two-phase validation and the `serde` feature, with an example that compiles.
- [ ] **Step 2: Run** `cargo fmt --check && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked --all-features && cargo test --release -- --ignored && cargo doc --no-deps --all-features`. Expected: all green, 0 doc warnings, and `git diff --stat tests/golden` limited to new files.
- [ ] **Step 3: Commit** with the message `docs: Plan 2 status, deviations 17-19, library scanning API`.
