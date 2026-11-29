"""Scripted fake network servers for the scan fixtures (loopback only).

A scenario file (tools/reference/scenarios/*.json) describes everything the
scanner may talk to. The same files drive the Rust fakes in
tests/support/fakes.rs, so the conventions below are the contract. Scan
scenarios have every section; page scenarios (``page_*.json``, see
golden.py ``gen_page``) have only ``connect``.

* ``dns_servers``: a list; each entry is one fake DNS server (UDP and TCP on
  the same 127.0.0.1 port) mapping ``"<qname> <TYPE>"`` to a reply script.
  The qname is matched case-insensitively and without a trailing dot (the
  root is written ``.``); the TYPE is the mnemonic (``A``, ``NS``, ...).
  A script has ``rcode`` (NOERROR, NXDOMAIN, SERVFAIL, REFUSED or
  YXDOMAIN; default NOERROR), ``answer`` and ``authority`` (lists of RR text
  ``"<owner> <ttl> <class> <type> <rdata>"``, names absolute; each line is
  sent as its own RR, in order, so repeated lines are repeated on the wire),
  ``delay_ms`` (default 0), ``truncate`` (UDP reply carries only the header,
  question and TC; TCP gets the full reply) and ``drop`` (never reply, UDP or
  TCP). Unknown questions get NXDOMAIN with empty sections. Replies are built
  with dnspython ``make_response`` (ID, question, RD and EDNS echoed).
* ``connect``: ``"<host>:<port>"`` -> endpoint. ``host`` is matched as the
  literal string given to ``connect()`` (an IP, a WHOIS server name, an MX
  hostname, or ``""``), never resolved. Each endpoint is its own TCP server.
  Every payload string (``response``, ``greeting``, ``replies``, WHOIS text)
  is a sequence of latin-1 code points sent as those raw bytes, so any byte
  sequence can be scripted.
  Every endpoint records, per connection and in accept order, the raw bytes
  it received (for TLS, the decrypted bytes; a failed handshake records
  nothing, an empty entry).
  - ``http``: reads the request up to the blank line and picks a route by
    the request target exactly as sent (``/path?query``, or the whole URL in
    a proxy's absolute-form request): ``routes[target]``, else
    ``{"response": response}``. A route has ``response`` and optional
    ``delay_ms`` (wait before answering), ``body_repeat``
    (``{"chunk": <latin-1>, "times": n}``: ``chunk`` sent ``n`` times after
    ``response``) and ``stall_after_headers`` (after sending, keep the
    connection open and silent until the client closes it; the name says
    what it is for: ``response`` is then usually just a head). Without a
    stall the server closes after sending (TLS: close_notify first).
    Optional ``tls: true`` serves TLS with tests/data/tls/{cert,key}.pem
    (self-signed; SANs ``secure.test``, ``www.example.test``,
    ``other.test``, ``localhost`` and ``127.0.0.1``). The recording of a
    TLS connection stops at the server's close_notify, in both fakes
    (Python's ssl sends one only through unwrap(), which then reads the
    peer's shutdown itself); a plain connection is recorded until it
    closes.
  - ``proxy``: reads a request head and records it. ``CONNECT host:port``:
    answers ``HTTP/1.1 200 Connection established`` and a blank line, then
    tunnels raw bytes to the ``connect`` endpoint ``host:port``. Any other
    method (absolute-form ``GET http://host[:port]/...``): forwards the
    head unchanged to the endpoint for that URL's host and port (80 by
    default) and tunnels the reply back. A target that is not a ``connect``
    endpoint is closed without a reply. Only the head is recorded, never
    the tunnelled bytes (the endpoint records those).
  - ``smtp``: sends ``greeting`` (nothing if empty) on accept; then for each
    line received sends the next entry of ``replies``. After
    ``stall_after`` replies (``0`` = right after the greeting; ``null`` =
    never) it goes silent but keeps the connection open. When ``replies``
    is exhausted it closes on the next line.
  - ``whois``: reads one line (the query, CR/LF stripped), sends
    ``whois["<host> <query>"]`` (empty if absent), then closes. ``host`` is
    the endpoint's configured server name, i.e. the host part of its key.
  - ``refused``: a port with nothing listening (a socket bound to it and
    never put in the listening state), so a connection to it is refused.

``NetworkGuard`` replaces the socket entry points the scanner and dnspython
use, so that nothing but these fakes is reachable (default deny). A
``connect`` key's host is also a name: ``getaddrinfo(host, port)`` answers
it with its fake's 127.0.0.1 address, so urllib's ``create_connection``
works unchanged.
"""

import ctypes
import ctypes.util
import errno
import os
import selectors
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from pathlib import Path

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

LOOPBACK = "127.0.0.1"
RCODES = ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "YXDOMAIN")
DNS_FIELDS = {"rcode", "answer", "authority", "delay_ms", "truncate", "drop"}
# kind -> (required fields, optional fields)
KIND_FIELDS = {
    "http": ({"kind", "response"}, {"tls", "routes"}),
    "smtp": ({"kind", "greeting", "replies", "stall_after"}, set()),
    "whois": ({"kind"}, set()),
    "proxy": ({"kind"}, set()),
    "refused": ({"kind"}, set()),
}
ROUTE_FIELDS = ({"response"}, {"delay_ms", "stall_after_headers", "body_repeat"})
TICK = 0.05  # every blocking wait in the fakes is sliced to notice stop()
TLS_DIR = Path(__file__).resolve().parents[2] / "tests" / "data" / "tls"
CONNECT_OK = b"HTTP/1.1 200 Connection established\r\n\r\n"

# Originals, captured before any patching: the fakes themselves use these.
_SOCKET_CONNECT = socket.socket.connect
_SOCKET_CONNECT_EX = socket.socket.connect_ex
_SOCKET_SENDTO = socket.socket.sendto
_GETADDRINFO = socket.getaddrinfo
_GETHOSTBYNAME = socket.gethostbyname
_GETHOSTBYNAME_EX = socket.gethostbyname_ex


def latin1(text):
    return text.encode("latin-1")


def dns_key(qname, rdtype):
    if qname in (".", ""):
        name = "."
    else:
        name = qname.rstrip(".").lower()
    return "%s %s" % (name, rdtype.upper())


def parse_rr(line):
    owner, ttl, rdclass, rdtype, rdata = line.split(None, 4)
    rd = dns.rdata.from_text(rdclass, rdtype, rdata, origin=dns.name.root, relativize=False)
    return dns.rrset.from_rdata(dns.name.from_text(owner), int(ttl), rd)


def split_hostport(key):
    host, _, port = key.rpartition(":")
    return host, int(port)


def check_fields(where, obj, fields):
    required, optional = fields
    assert required <= set(obj) <= required | optional, "%s: fields %s" % (where, sorted(obj))


def gai_strerror(code):
    """The platform's gai_strerror(), as socket.gaierror's message uses it."""
    libc = ctypes.CDLL(ctypes.util.find_library("c"))
    libc.gai_strerror.restype = ctypes.c_char_p
    libc.gai_strerror.argtypes = [ctypes.c_int]
    return libc.gai_strerror(code).decode()


def request_target(head):
    """The request target of a request head, as sent (None if absent)."""
    parts = head.split(b"\r\n", 1)[0].split(b" ")
    return parts[1].decode("latin-1") if len(parts) >= 3 else None


def section(sc, key, default):
    """``sc[key]``; only page scenarios (``page_*``) may leave it out."""
    if sc.get("name", "").startswith("page_"):
        return sc.get(key, default)
    return sc[key]


def validate_scenario(sc):
    for i, table in enumerate(section(sc, "dns_servers", [])):
        for key, entry in table.items():
            qname, rdtype = key.rsplit(" ", 1)
            assert key == dns_key(qname, rdtype), "dns key not canonical: %r" % key
            dns.rdatatype.from_text(rdtype)
            extra = set(entry) - DNS_FIELDS
            assert not extra, "dns_servers[%d][%r]: unknown fields %s" % (i, key, extra)
            assert entry.get("rcode", "NOERROR") in RCODES, key
            for line in entry.get("answer", []) + entry.get("authority", []):
                parse_rr(line)
    for key, ep in sc["connect"].items():
        split_hostport(key)
        check_fields("connect[%r]" % key, ep, KIND_FIELDS[ep["kind"]])
        for text in [ep.get("response", ""), ep.get("greeting", "")] + ep.get("replies", []):
            latin1(text)
        assert ep.get("tls", False) in (True, False), key
        for target, route in ep.get("routes", {}).items():
            check_fields("connect[%r].routes[%r]" % (key, target), route, ROUTE_FIELDS)
            latin1(route["response"])
            rep = route.get("body_repeat")
            if rep is not None:
                assert set(rep) == {"chunk", "times"} and rep["times"] >= 0, (key, target)
                latin1(rep["chunk"])
    for key, text in section(sc, "whois", {}).items():
        server, _, query = key.partition(" ")
        assert server and query, key
        assert "%s:43" % server in sc["connect"], "whois server not in connect: %s" % server
        latin1(text)


# ---------------------------------------------------------------- plumbing

class _Server:
    """Common bookkeeping: threads, stop flag and peers seen."""

    def __init__(self):
        self.stop_event = threading.Event()
        self.threads = []
        self.peers = []
        self.lock = threading.Lock()

    def spawn(self, target, *args):
        t = threading.Thread(target=target, args=args, daemon=True)
        with self.lock:
            self.threads.append(t)
        t.start()

    def note_peer(self, addr):
        with self.lock:
            self.peers.append(addr[0])

    def recv_some(self, conn, n=65536):
        """recv() that gives up when the server stops; b'' on EOF/error."""
        while not self.stop_event.is_set():
            try:
                return conn.recv(n)
            except socket.timeout:
                continue
            except OSError:
                return b""
        return b""

    def recv_until(self, conn, marker, deadline):
        buf = b""
        while marker not in buf and time.monotonic() < deadline:
            data = self.recv_some(conn)
            if not data:
                break
            buf += data
        return buf

    def send(self, conn, data):
        """sendall() with a generous timeout; False if the peer went away."""
        conn.settimeout(3)
        try:
            conn.sendall(data)
            return True
        except OSError:
            return False
        finally:
            try:
                conn.settimeout(TICK)
            except OSError:
                pass

    def finish(self, conn):
        """Half-close, then wait for the peer to close, so unread request
        bytes never turn our close into an RST that eats the reply. The
        drain reads through ``conn``, so a recorder records it. TLS: send
        close_notify, then wait (bounded) for the peer to close; what
        arrives meanwhile is not recorded (see the module docstring)."""
        inner = conn.sock if isinstance(conn, _Recorded) else conn
        if isinstance(inner, ssl.SSLSocket):
            inner.settimeout(1)
            try:
                inner.unwrap().close()
            except (OSError, ValueError):
                pass
            inner.close()
            return
        try:
            conn.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and self.recv_some(conn):
                pass
        except OSError:
            pass
        conn.close()

    def join(self):
        self.stop_event.set()
        for t in list(self.threads):
            t.join(5)
        alive = [t for t in self.threads if t.is_alive()]
        assert not alive, "fake server threads still running: %d" % len(alive)


class _Recorded:
    """A connection whose received bytes are appended to ``buf`` while
    ``on`` is set; everything else is the wrapped socket's."""

    def __init__(self, sock, buf):
        self.sock = sock
        self.buf = buf
        self.on = True

    def recv(self, n):
        data = self.sock.recv(n)
        if self.on:
            self.buf += data
        return data

    def __getattr__(self, name):
        return getattr(self.sock, name)


def _bind_pair():
    """A TCP listener and a UDP socket on the same free 127.0.0.1 port."""
    for _ in range(50):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((LOOPBACK, 0))
        port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind((LOOPBACK, port))
        except OSError:
            tcp.close()
            udp.close()
            continue
        tcp.listen(16)
        return tcp, udp, port
    raise RuntimeError("no free port pair")


# ---------------------------------------------------------------- DNS

class FakeDns(_Server):
    def __init__(self, table):
        super().__init__()
        self.table = dict(table)
        self.tcp, self.udp, self.port = _bind_pair()
        self.queries = []

    def start(self):
        self.spawn(self._loop)
        return self

    def _loop(self):
        sel = selectors.DefaultSelector()
        sel.register(self.udp, selectors.EVENT_READ, "udp")
        sel.register(self.tcp, selectors.EVENT_READ, "tcp")
        try:
            while not self.stop_event.is_set():
                for key, _ in sel.select(TICK):
                    if key.data == "udp":
                        data, addr = self.udp.recvfrom(65535)
                        self.note_peer(addr)
                        self.spawn(self._udp_request, data, addr)
                    else:
                        conn, addr = self.tcp.accept()
                        self.note_peer(addr)
                        self.spawn(self._tcp_conn, conn)
        finally:
            sel.close()
            self.udp.close()
            self.tcp.close()

    def _reply(self, data, tcp):
        """The wire reply for a query, or None for no reply."""
        try:
            query = dns.message.from_wire(data)
        except Exception:
            return None
        if len(query.question) != 1:
            return None
        q = query.question[0]
        key = dns_key(q.name.to_text(), dns.rdatatype.to_text(q.rdtype))
        with self.lock:
            self.queries.append(("tcp" if tcp else "udp", key))
        entry = self.table.get(key)
        response = dns.message.make_response(query)
        if entry is None:
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response.to_wire()
        if entry.get("drop"):
            return None
        delay = entry.get("delay_ms", 0) / 1000.0
        if delay and self.stop_event.wait(delay):
            return None
        response.set_rcode(dns.rcode.from_text(entry.get("rcode", "NOERROR")))
        if entry.get("truncate") and not tcp:
            response.flags |= dns.flags.TC
            return response.to_wire()
        for line in entry.get("answer", []):
            response.answer.append(parse_rr(line))
        for line in entry.get("authority", []):
            response.authority.append(parse_rr(line))
        return response.to_wire()

    def _udp_request(self, data, addr):
        wire = self._reply(data, tcp=False)
        if wire is not None and not self.stop_event.is_set():
            assert addr[0] == LOOPBACK, addr
            try:
                _SOCKET_SENDTO(self.udp, wire, addr)
            except OSError:
                pass

    def _tcp_conn(self, conn):
        conn.settimeout(TICK)
        try:
            buf = b""
            while not self.stop_event.is_set():
                while len(buf) < 2 or len(buf) < 2 + struct.unpack("!H", buf[:2])[0]:
                    data = self.recv_some(conn)
                    if not data:
                        return
                    buf += data
                size = struct.unpack("!H", buf[:2])[0]
                msg, buf = buf[2:2 + size], buf[2 + size:]
                wire = self._reply(msg, tcp=True)
                if wire is not None:
                    conn.sendall(struct.pack("!H", len(wire)) + wire)
        except OSError:
            pass
        finally:
            conn.close()


# ---------------------------------------------------------------- TCP endpoints

class FakeTcp(_Server):
    def __init__(self, name, endpoint, whois_table):
        super().__init__()
        self.name = name  # configured host (WHOIS server name)
        self.ep = endpoint
        self.whois_table = whois_table
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((LOOPBACK, 0))
        self.refused = endpoint["kind"] == "refused"
        if not self.refused:
            self.sock.listen(16)
        self.sock.settimeout(TICK)
        self.port = self.sock.getsockname()[1]
        self.handler = {"http": self._http, "smtp": self._smtp, "whois": self._whois,
                        "proxy": self._proxy, "refused": None}[endpoint["kind"]]
        self.tls = None
        if endpoint.get("tls"):
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(TLS_DIR / "cert.pem", TLS_DIR / "key.pem")
        self.received = []  # one bytearray per connection, accept order
        self.routes = {}  # the scenario's connect map, for proxies (FakeNet sets it)

    def start(self):
        if not self.refused:
            self.spawn(self._loop)
        return self

    def join(self):
        super().join()
        if self.refused:
            self.sock.close()

    def _loop(self):
        try:
            while not self.stop_event.is_set():
                try:
                    conn, addr = self.sock.accept()
                except socket.timeout:
                    continue
                self.note_peer(addr)
                conn.settimeout(TICK)
                buf = bytearray()
                with self.lock:
                    self.received.append(buf)
                self.spawn(self._serve, conn, buf)
        finally:
            self.sock.close()

    def _serve(self, conn, buf):
        try:
            if self.tls is not None:
                conn.settimeout(3)
                try:
                    conn = self.tls.wrap_socket(conn, server_side=True)
                except OSError:
                    conn.close()  # failed handshake: nothing recorded
                    return
                conn.settimeout(TICK)
            self.handler(_Recorded(conn, buf))
        except OSError:
            conn.close()

    def _http(self, conn):
        head = self.recv_until(conn, b"\r\n\r\n", time.monotonic() + 3)
        route = self.ep.get("routes", {}).get(request_target(head))
        if route is None:
            route = {"response": self.ep["response"]}
        delay = route.get("delay_ms", 0) / 1000.0
        if delay and self.stop_event.wait(delay):
            conn.close()
            return
        if not self.send(conn, latin1(route["response"])):
            conn.close()
            return
        rep = route.get("body_repeat")
        if rep:
            chunk = latin1(rep["chunk"])
            for _ in range(rep["times"]):
                if self.stop_event.is_set() or not self.send(conn, chunk):
                    conn.close()
                    return
        if route.get("stall_after_headers"):
            while self.recv_some(conn):
                pass  # silent until the client closes (or stop)
            conn.close()
            return
        self.finish(conn)

    def _proxy(self, conn):
        head = self.recv_until(conn, b"\r\n\r\n", time.monotonic() + 3)
        conn.on = False  # the head only; the target endpoint records the rest
        first = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        if len(first) < 3:
            conn.close()
            return
        method, target = first[0], first[1]
        if method == "CONNECT":
            host, port = split_hostport(target)
            end = head.find(b"\r\n\r\n")
            forward = head[end + 4:] if end >= 0 else b""
        else:
            netloc = urllib.parse.urlsplit(target).netloc
            host, sep, port = netloc.rpartition(":")
            if not sep or not port.isdigit():
                host, port = netloc, "80"
            port = int(port)
            forward = head
        fake = self.routes.get((host, port))
        if fake is None:
            conn.close()
            return
        if method == "CONNECT" and not self.send(conn, CONNECT_OK):
            conn.close()
            return
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.settimeout(3)
        try:
            _SOCKET_CONNECT(upstream, (LOOPBACK, fake))
            if forward:
                upstream.sendall(forward)
        except OSError:
            upstream.close()
            conn.close()
            return
        self._splice(conn.sock, upstream)

    def _splice(self, a, b):
        """Copy bytes both ways until both sides have closed (a side's EOF
        is passed on as a half-close) or the server stops."""
        sel = selectors.DefaultSelector()
        peer = {a: b, b: a}
        for s in (a, b):
            s.settimeout(TICK)
            sel.register(s, selectors.EVENT_READ)
        try:
            while len(sel.get_map()) and not self.stop_event.is_set():
                for key, _ in sel.select(TICK):
                    src = key.fileobj
                    try:
                        data = src.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        sel.unregister(src)
                        try:
                            peer[src].shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                    elif not self.send(peer[src], data):
                        return
        finally:
            sel.close()
            a.close()
            b.close()

    def _smtp(self, conn):
        greeting = self.ep["greeting"]
        replies = self.ep["replies"]
        stall_after = self.ep["stall_after"]
        if greeting and not self.send(conn, latin1(greeting)):
            conn.close()
            return
        sent = 0
        stalled = stall_after == 0
        buf = b""
        while not self.stop_event.is_set():
            while b"\n" not in buf:
                data = self.recv_some(conn)
                if not data:
                    conn.close()
                    return
                buf += data
            _, buf = buf.split(b"\n", 1)
            if stalled:
                continue
            if sent >= len(replies):
                break
            if not self.send(conn, latin1(replies[sent])):
                conn.close()
                return
            sent += 1
            if stall_after is not None and sent >= stall_after:
                stalled = True
        self.finish(conn)

    def _whois(self, conn):
        line = self.recv_until(conn, b"\n", time.monotonic() + 3)
        query = line.split(b"\n", 1)[0].rstrip(b"\r").decode("latin-1")
        text = self.whois_table.get("%s %s" % (self.name, query), "")
        if not self.send(conn, latin1(text)):
            conn.close()
            return
        self.finish(conn)


# ---------------------------------------------------------------- network

class FakeNet:
    """All fake servers of one scenario."""

    def __init__(self, scenario):
        validate_scenario(scenario)
        self.dns = [FakeDns(t) for t in section(scenario, "dns_servers", [])]
        self.tcp = {}
        self.keys = {}
        for key, ep in sorted(scenario["connect"].items()):
            host, port = split_hostport(key)
            self.tcp[(host, port)] = FakeTcp(host, ep, section(scenario, "whois", {}))
            self.keys[(host, port)] = key
        for s in self.tcp.values():
            s.routes = self.connect_map

    def __enter__(self):
        for s in self.dns + list(self.tcp.values()):
            s.start()
        return self

    def __exit__(self, *exc):
        for s in self.dns + list(self.tcp.values()):
            s.join()
        return False

    @property
    def dns_ports(self):
        return [s.port for s in self.dns]

    @property
    def connect_map(self):
        return {k: s.port for k, s in self.tcp.items()}

    def requests(self):
        """``connect`` key -> the raw bytes received on each connection, in
        accept order (read after the servers have stopped)."""
        return {self.keys[k]: [bytes(b) for b in s.received] for k, s in self.tcp.items()}

    def peers(self):
        out = []
        for s in self.dns + list(self.tcp.values()):
            out.extend(s.peers)
        return out


class NetworkGuard:
    """Default-deny routing of every outbound socket operation.

    * ``socket.connect``/``connect_ex``: ``(host, port)`` found in the
      scenario's connect map goes to that fake; ``127.0.0.1:<fake port>``
      (a fake TCP endpoint, or dnspython's TCP fallback to a fake DNS
      server) passes; anything else is refused with
      ``ConnectionRefusedError`` and logged as denied.
    * ``socket.sendto`` (dnspython UDP, unconnected sockets): only to
      ``127.0.0.1:<fake DNS port>``; anything else is a violation.
    * ``getaddrinfo(host, port)`` with ``(host, port)`` in the connect map
      answers ``127.0.0.1:<that fake's port>`` (one AF_INET/SOCK_STREAM
      entry) and is logged as resolved; the literal ``127.0.0.1`` is
      resolved for real. ``gethostbyname*`` resolve only ``127.0.0.1``.
      Any other lookup is a violation (it would leave the host).

    ``page=True`` (page goldens) makes the failures look like the real
    thing instead: an unknown name raises ``socket.gaierror(EAI_NONAME,
    gai_strerror(EAI_NONAME))`` and is logged as unresolved, not as a
    violation, and a denied connection raises ``ConnectionRefusedError``
    with ``os.strerror(ECONNREFUSED)``.

    Every routed connection and every violation is logged; ``check()``
    asserts that each connection went to a fake on 127.0.0.1 and that there
    were no violations.
    """

    def __init__(self, net, page=False):
        self.routes = net.connect_map
        self.dns_ports = set(net.dns_ports)
        self.fake_ports = self.dns_ports | set(self.routes.values())
        self.page = page
        self.connected = []  # (requested, actual)
        self.denied = []
        self.resolved = []  # (host, port)
        self.unresolved = []  # (function, host), page mode only
        self.violations = []
        self.lock = threading.Lock()

    def _route(self, address):
        host, port = address[0], address[1]
        if (host, port) in self.routes:
            return (LOOPBACK, self.routes[(host, port)])
        if host == LOOPBACK and port in self.fake_ports:
            return (LOOPBACK, port)
        return None

    def _unknown(self, what, host):
        if self.page:
            self._log(self.unresolved, (what, host))
            raise socket.gaierror(socket.EAI_NONAME, gai_strerror(socket.EAI_NONAME))
        self._log(self.violations, (what, repr(host)))
        raise socket.gaierror(socket.EAI_NONAME, "denied by NetworkGuard")

    def _refused(self):
        if self.page:
            return ConnectionRefusedError(errno.ECONNREFUSED, os.strerror(errno.ECONNREFUSED))
        return ConnectionRefusedError(errno.ECONNREFUSED, "denied by NetworkGuard")

    def _log(self, bucket, item):
        with self.lock:
            bucket.append(item)

    def __enter__(self):
        guard = self

        def connect(sock, address):
            actual = guard._route(address)
            if actual is None:
                guard._log(guard.denied, tuple(address[:2]))
                raise guard._refused()
            guard._log(guard.connected, (tuple(address[:2]), actual))
            return _SOCKET_CONNECT(sock, actual)

        def connect_ex(sock, address):
            actual = guard._route(address)
            if actual is None:
                guard._log(guard.denied, tuple(address[:2]))
                return errno.ECONNREFUSED
            guard._log(guard.connected, (tuple(address[:2]), actual))
            return _SOCKET_CONNECT_EX(sock, actual)

        def sendto(sock, data, *args):
            address = args[-1]
            if not (isinstance(address, tuple) and address[0] == LOOPBACK
                    and address[1] in guard.dns_ports):
                guard._log(guard.violations, ("sendto", repr(address)))
                raise PermissionError(errno.EPERM, "denied by NetworkGuard")
            return _SOCKET_SENDTO(sock, data, *args)

        def lookup(orig, what):
            def wrapped(host, *args, **kwargs):
                if host != LOOPBACK:
                    guard._unknown(what, host)
                return orig(host, *args, **kwargs)
            return wrapped

        def getaddrinfo(host, port, *args, **kwargs):
            if host == LOOPBACK:
                return _GETADDRINFO(host, port, *args, **kwargs)
            if isinstance(port, str) and port.isdigit():
                port = int(port)
            fake = guard.routes.get((host, port))
            if fake is None:
                guard._unknown("getaddrinfo", host)
            guard._log(guard.resolved, (host, port))
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (LOOPBACK, fake))]

        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.socket.sendto = sendto
        socket.getaddrinfo = getaddrinfo
        socket.gethostbyname = lookup(_GETHOSTBYNAME, "gethostbyname")
        socket.gethostbyname_ex = lookup(_GETHOSTBYNAME_EX, "gethostbyname_ex")
        return self

    def __exit__(self, *exc):
        socket.socket.connect = _SOCKET_CONNECT
        socket.socket.connect_ex = _SOCKET_CONNECT_EX
        socket.socket.sendto = _SOCKET_SENDTO
        socket.getaddrinfo = _GETADDRINFO
        socket.gethostbyname = _GETHOSTBYNAME
        socket.gethostbyname_ex = _GETHOSTBYNAME_EX
        return False

    def check(self, net):
        assert not self.violations, "network violations: %r" % self.violations
        for requested, actual in self.connected:
            assert actual[0] == LOOPBACK and actual[1] in self.fake_ports, (requested, actual)
        peers = net.peers()
        assert all(p == LOOPBACK for p in peers), "non-loopback peer: %r" % peers
