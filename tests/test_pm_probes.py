"""
ping-monitor probes. ICMP is exercised against a FAKE ping socket (the sandbox these were written in forbids
unprivileged ICMP, so no real packet is sent here; see test_real_icmp_loopback, which runs only where it is allowed).
TCP is exercised against real local sockets.
"""
import errno
import socket

import pytest

from uapp.plugins.ping_monitor import probes
from uapp.plugins.ping_monitor.probes import Result

CFG = {"probe_timeout": 0.5, "probe_attempts": 2}


# ------------------------------------------------------------------ packets

def test_checksum_known_vectors():
    assert probes.checksum(b"\x08\x00\x00\x00\x00\x00\x00\x00") == 0xF7FF        # echo request, no payload
    pkt = probes.build_echo(False, 0x1234, 7, b"hello world")
    assert probes.checksum(pkt) == 0                                            # a valid packet sums to zero
    assert probes.checksum(b"\x01") == probes.checksum(b"\x01\x00")             # odd length is padded


def test_build_echo_fields_v4_and_v6():
    import struct
    p4 = probes.build_echo(False, 0xABCD, 9, b"xyz")
    t, c, csum, ident, seq = struct.unpack("!BBHHH", p4[:8])
    assert (t, c, ident, seq, p4[8:]) == (8, 0, 0xABCD, 9, b"xyz") and csum != 0
    p6 = probes.build_echo(True, 1, 2, b"q")
    assert struct.unpack("!BBHHH", p6[:8]) == (128, 0, 0, 1, 2)                  # kernel fills the v6 checksum


def test_parse_reply_variants():
    import struct
    reply = struct.pack("!BBHHH", 0, 0, 0, 5, 3) + b"PAYLOAD"
    assert probes.parse_reply(reply, False) == (True, 3, b"PAYLOAD")
    with_ip = bytes([0x45]) + bytes(19) + reply                                  # a leading 20-byte IPv4 header is skipped
    assert probes.parse_reply(with_ip, False) == (True, 3, b"PAYLOAD")
    request_not_reply = struct.pack("!BBHHH", 8, 0, 0, 5, 3) + b"x"
    assert probes.parse_reply(request_not_reply, False)[0] is False
    v6 = struct.pack("!BBHHH", 129, 0, 0, 5, 3) + b"Z"
    assert probes.parse_reply(v6, True) == (True, 3, b"Z")
    assert probes.parse_reply(b"\x00\x01", False) == (False, None, b"")           # too short


# ------------------------------------------------------------------ a fake ping socket

class FakeSocket:
    def __init__(self, behaviour, log):
        self.behaviour, self.log, self.sent, self.closed = behaviour, log, None, False

    def settimeout(self, t):
        self.timeout = t

    def sendto(self, pkt, addr):
        import struct
        self.sent, self.addr = pkt, addr
        if self.behaviour == "send_unreachable":
            raise OSError(errno.EHOSTUNREACH, "No route to host")
        if self.behaviour == "send_nobufs":
            raise OSError(errno.ENOBUFS, "No buffer space")
        self.kind, _c, _s, self.ident, self.seq = struct.unpack("!BBHHH", pkt[:8])

    def recvfrom(self, n):
        import struct
        b = self.behaviour
        if b == "silent":
            raise socket.timeout()
        if b == "recv_unreachable":
            raise OSError(errno.EHOSTUNREACH, "No route to host")
        reply_type = 129 if self.kind == 128 else 0
        payload = self.sent[8:]
        if b in ("wrong_seq_only", "wrong_payload_only"):
            if getattr(self, "_gave_wrong", False):
                raise socket.timeout()
            self._gave_wrong = True
            seq = self.seq + 5 if b == "wrong_seq_only" else self.seq
            body = payload if b == "wrong_seq_only" else b"someone else's ping"
            return struct.pack("!BBHHH", reply_type, 0, 0, self.ident, seq) + body, (self.addr[0], 0)
        if b == "wrong_seq_then_echo" and not getattr(self, "_gave_wrong", False):
            self._gave_wrong = True
            return struct.pack("!BBHHH", reply_type, 0, 0, self.ident, self.seq + 5) + payload, (self.addr[0], 0)
        if b == "wrong_payload_then_echo" and not getattr(self, "_gave_wrong", False):
            self._gave_wrong = True
            return struct.pack("!BBHHH", reply_type, 0, 0, self.ident, self.seq) + b"someone else's ping", (self.addr[0], 0)
        data = struct.pack("!BBHHH", reply_type, 0, 0, self.ident, self.seq) + payload
        if b == "echo_with_ip_header":
            data = bytes([0x45]) + bytes(19) + data
        return data, (self.addr[0], 0)

    def close(self):
        self.closed = True


def factory(*behaviours, log=None):
    """A socket constructor handing out the scripted behaviours in order (last one repeats)."""
    log = log if log is not None else []
    seq = list(behaviours)

    def make(fam, typ, proto):
        b = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(b, OSError):
            raise b
        s = FakeSocket(b, log)
        log.append((fam, typ, proto, s))
        return s
    return make


class Clock:
    def __init__(self, step=0.005):
        self.t, self.step = 100.0, step

    def __call__(self):
        self.t += self.step
        return self.t


def fake_resolve(host, port, type=0):
    if host == "nope.invalid":
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    return [(fam, socket.SOCK_DGRAM, 0, "", (host if ":" in host or host[0].isdigit() else "192.0.2.7", 0))]


def ping(host="192.0.2.1", *behaviours, attempts=2, timeout=0.5, log=None):
    return probes.icmp_probe(host, timeout, attempts, sock_factory=factory(*behaviours, log=log),
                             resolve=fake_resolve, clock=Clock())


# ------------------------------------------------------------------ ICMP behaviour

def test_echo_reply_is_up_with_a_round_trip_time():
    log = []
    r = ping("192.0.2.1", "echo", log=log)
    assert r.ok and r.kind == "ok" and r.error == "" and r.rtt_ms == pytest.approx(10.0)
    fam, typ, proto, sock = log[0]
    assert (fam, typ, proto) == (socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)     # a ping socket, not a raw one
    assert sock.addr == ("192.0.2.1", 0) and sock.closed


def test_a_reply_wrapped_in_an_ip_header_is_accepted():
    assert ping("192.0.2.1", "echo_with_ip_header").ok


def test_other_peoples_icmp_packets_are_ignored_not_counted_as_the_device():
    assert ping("192.0.2.1", "wrong_seq_then_echo").ok                # same socket gets a stray packet, then ours
    assert ping("192.0.2.1", "wrong_payload_then_echo").ok


@pytest.mark.parametrize("behaviour", ["wrong_seq_only", "wrong_payload_only"])
def test_a_stray_packet_on_its_own_is_NOT_taken_as_the_device_answering(behaviour):
    r = ping("192.0.2.1", behaviour, attempts=1)
    assert (r.ok, r.kind, r.error) == (False, "fail", "timed out")


def test_no_reply_after_all_attempts_is_a_failure_not_an_error():
    log = []
    r = ping("192.0.2.1", "silent", attempts=3, log=log)
    assert (r.ok, r.kind, r.error) == (False, "fail", "timed out")
    assert len(log) == 3 and all(s.closed for *_x, s in log)         # one socket per attempt, all closed


def test_one_good_attempt_among_failures_is_up():
    r = ping("192.0.2.1", "silent", "echo", attempts=2)
    assert r.ok and r.kind == "ok"


def test_ipv6_uses_icmpv6_echo():
    log = []
    r = ping("2001:db8::1", "echo", log=log)
    fam, typ, proto, sock = log[0]
    assert r.ok and (fam, proto) == (socket.AF_INET6, socket.IPPROTO_ICMPV6) and sock.kind == 128


def test_name_that_does_not_resolve_is_a_failure_with_a_clear_reason():
    r = ping("nope.invalid", "echo")
    assert (r.ok, r.kind) == (False, "fail") and "cannot resolve 'nope.invalid'" in r.error


@pytest.mark.parametrize("where,behaviour", [("send", "send_unreachable"), ("recv", "recv_unreachable")])
def test_unreachable_is_a_device_failure(where, behaviour):
    r = ping("192.0.2.1", behaviour, attempts=1)
    assert (r.ok, r.kind, r.error) == (False, "fail", "host or network unreachable")


@pytest.mark.parametrize("err", [errno.EACCES, errno.EPERM])
def test_not_permitted_to_open_a_ping_socket_is_a_MONITOR_error_with_the_fix(err, monkeypatch, tmp_path):
    rng = tmp_path / "ping_group_range"
    rng.write_text("1\t0\n")
    monkeypatch.setattr(probes, "PING_GROUP_RANGE", str(rng))
    r = ping("192.0.2.1", OSError(err, "Permission denied"))
    assert (r.ok, r.kind) == (False, "error")                         # NOT "down": that is the appliance's problem
    assert "net.ipv4.ping_group_range" in r.error and "'1 0'" in r.error and "sysctl -w" in r.error
    assert "/etc/sysctl.d/90-uapp-ping.conf" in r.error


def test_resource_exhaustion_is_a_monitor_error():
    assert ping("192.0.2.1", OSError(errno.EMFILE, "Too many open files")).kind == "error"
    assert ping("192.0.2.1", "send_nobufs").kind == "error"
    assert ping("2001:db8::1", OSError(errno.EAFNOSUPPORT, "Address family not supported")).kind == "error"


def test_icmp_permitted_reports_the_fix_or_nothing():
    ok, why = probes.icmp_permitted(factory("echo"))
    assert ok and why == ""
    ok, why = probes.icmp_permitted(factory(OSError(errno.EACCES, "Permission denied")))
    assert not ok and "sysctl" in why
    ok, why = probes.icmp_permitted(factory(OSError(errno.EMFILE, "Too many open files")))
    assert not ok and "Too many open files" in why


def test_ping_permission_help_survives_an_unreadable_sysctl(monkeypatch):
    monkeypatch.setattr(probes, "PING_GROUP_RANGE", "/nonexistent/ping_group_range")
    assert "currently 'unreadable'" in probes.ping_permission_help()


# ------------------------------------------------------------------ TCP (real sockets)

@pytest.fixture
def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    yield s
    s.close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_tcp_open_port_is_up_with_a_connect_time(listener):
    r = probes.tcp_probe("127.0.0.1", listener.getsockname()[1], 1.0)
    assert r.ok and r.kind == "ok" and r.rtt_ms is not None and r.rtt_ms < 1000


def test_tcp_closed_port_is_a_failure_with_the_reason():
    p = closed_port()
    r = probes.tcp_probe("127.0.0.1", p, 1.0)
    assert (r.ok, r.kind) == (False, "fail") and r.error == f"connection refused on port {p}"


@pytest.mark.parametrize("exc,expect,kind", [
    (socket.timeout(), "timed out", "fail"),
    (socket.gaierror(socket.EAI_NONAME, "x"), "cannot resolve 'h'", "fail"),
    (OSError(errno.EHOSTUNREACH, "No route"), "host or network unreachable", "fail"),
    (OSError(errno.EMFILE, "Too many open files"), "Too many open files", "error"),
    (OSError(errno.ECONNRESET, "Connection reset by peer"), "Connection reset by peer", "fail"),
])
def test_tcp_error_mapping(exc, expect, kind):
    def connect(addr, timeout):
        raise exc
    r = probes.tcp_probe("h", 80, 1.0, 1, connect=connect)
    assert r.kind == kind and expect in r.error


def test_tcp_one_good_attempt_wins():
    outcomes = [socket.timeout(), "ok"]

    class S:
        def close(self):
            pass

    def connect(addr, timeout):
        o = outcomes.pop(0)
        if isinstance(o, Exception):
            raise o
        return S()
    assert probes.tcp_probe("h", 80, 1.0, 2, connect=connect).ok


# ------------------------------------------------------------------ dispatch

def test_probe_dispatches_by_check_type(listener):
    port = listener.getsockname()[1]
    assert probes.probe({"check_type": "tcp", "host": "127.0.0.1", "port": port}, CFG).ok
    r = probes.probe({"check_type": "ping", "host": "192.0.2.1"}, CFG, sock_factory=factory("echo"), resolve=fake_resolve)
    assert r.ok


def test_probe_never_raises_an_unexpected_exception_becomes_a_monitor_error():
    def boom(*a, **k):
        raise RuntimeError("bug")
    r = probes.probe({"check_type": "tcp", "host": "h", "port": 1}, CFG, connect=boom)
    assert r.kind == "error" and "RuntimeError: bug" in r.error


def test_result_constructors():
    assert Result.good(3.14159).rtt_ms == 3.14 and Result.failed("x").kind == "fail" and Result.broken("y").kind == "error"


@pytest.mark.skipif(not probes.icmp_permitted()[0], reason="this host does not allow unprivileged ICMP sockets")
def test_real_icmp_loopback():
    r = probes.icmp_probe("127.0.0.1", 2.0, 2)
    assert r.ok and r.rtt_ms is not None
