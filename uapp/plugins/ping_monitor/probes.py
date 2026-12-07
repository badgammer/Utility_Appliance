"""
The checks themselves: an ICMP echo ("ping") and a TCP connect. Each returns a Result and never raises.

A Result has a `kind`:
  ok     the device answered
  fail   the device did not answer (timeout, refused, unreachable, name does not resolve). This counts against it.
  error  THIS APPLIANCE could not run the check (no permission to open an ICMP socket, out of file descriptors).
         That says nothing about the device, so it must never change a device's state or raise a DOWN alert.

ICMP USES UNPRIVILEGED "PING SOCKETS" (SOCK_DGRAM + IPPROTO_ICMP), not the `ping` program and not raw sockets.
The worker runs as the unprivileged service account with NoNewPrivileges=true, which also switches off the file
capability the `ping` binary relies on. A ping socket needs no capability, only that the account's group is inside
the kernel setting net.ipv4.ping_group_range. If it is not, probe() reports kind=error with the exact fix.
"""
import errno
import os
import random
import socket
import struct
import time
from dataclasses import dataclass

ICMP_ECHO, ICMP_ECHO_REPLY = 8, 0
ICMP6_ECHO, ICMP6_ECHO_REPLY = 128, 129
PING_GROUP_RANGE = "/proc/sys/net/ipv4/ping_group_range"

# errno values that mean "the appliance is not allowed or not able to do this", as opposed to "the device is down"
_MONITOR_ERRNOS = {errno.EPERM, errno.EACCES, errno.EPROTONOSUPPORT, errno.EAFNOSUPPORT, errno.EMFILE, errno.ENFILE,
                   errno.ENOBUFS, errno.ENOMEM}
_UNREACHABLE_ERRNOS = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED, errno.EHOSTDOWN, errno.ENETDOWN}


@dataclass
class Result:
    ok: bool
    rtt_ms: float = None
    error: str = ""
    kind: str = "ok"            # ok | fail | error

    @classmethod
    def good(cls, rtt_ms):
        return cls(True, round(rtt_ms, 2), "", "ok")

    @classmethod
    def failed(cls, why):
        return cls(False, None, why, "fail")

    @classmethod
    def broken(cls, why):
        return cls(False, None, why, "error")


# ------------------------------------------------------------------ ICMP packets

def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo(ipv6: bool, ident: int, seq: int, payload: bytes) -> bytes:
    kind = ICMP6_ECHO if ipv6 else ICMP_ECHO
    header = struct.pack("!BBHHH", kind, 0, 0, ident, seq)
    # For ICMPv6 the checksum covers a pseudo-header only the kernel knows, so it fills it in. Computing it for
    # IPv4 is harmless: the kernel recomputes it for ping sockets anyway.
    csum = 0 if ipv6 else checksum(header + payload)
    return struct.pack("!BBHHH", kind, 0, csum, ident, seq) + payload


def parse_reply(data: bytes, ipv6: bool):
    """(is_echo_reply, seq, payload) for a received ICMP message; tolerates a leading IPv4 header."""
    if not ipv6 and data and (data[0] >> 4) == 4 and len(data) >= 20:
        data = data[(data[0] & 0x0F) * 4:]
    if len(data) < 8:
        return False, None, b""
    kind, _code, _csum, _ident, seq = struct.unpack("!BBHHH", data[:8])
    return kind == (ICMP6_ECHO_REPLY if ipv6 else ICMP_ECHO_REPLY), seq, data[8:]


# ------------------------------------------------------------------ ICMP probe

def _resolve(host: str, resolve=socket.getaddrinfo):
    """(address, is_ipv6) for the first usable address, or raises socket.gaierror."""
    info = resolve(host, None, type=socket.SOCK_DGRAM)
    if not info:
        raise socket.gaierror(socket.EAI_NONAME, "no address")
    fam, _t, _p, _c, sockaddr = info[0]
    return sockaddr[0], fam == socket.AF_INET6


def ping_permission_help() -> str:
    try:
        current = open(PING_GROUP_RANGE).read().split()
        current = f"{current[0]} {current[1]}"
    except (OSError, IndexError):
        current = "unreadable"
    return (f"This appliance's service account (group id {os.getgid()}) is not allowed to send ICMP echo requests "
            f"(net.ipv4.ping_group_range is currently '{current}'). As root, run: "
            "sysctl -w net.ipv4.ping_group_range=\"0 2147483647\" and make it permanent with: "
            "echo 'net.ipv4.ping_group_range = 0 2147483647' > /etc/sysctl.d/90-uapp-ping.conf")


def icmp_probe(host: str, timeout: float = 2.0, attempts: int = 2, *, sock_factory=socket.socket,
               resolve=socket.getaddrinfo, clock=time.monotonic) -> Result:
    try:
        addr, v6 = _resolve(host, resolve)
    except socket.gaierror:
        return Result.failed(f"cannot resolve '{host}'")
    except OSError as exc:
        return Result.failed(f"name lookup failed: {exc}")
    fam, proto = (socket.AF_INET6, socket.IPPROTO_ICMPV6) if v6 else (socket.AF_INET, socket.IPPROTO_ICMP)
    last = "no reply"
    for attempt in range(max(1, attempts)):
        try:
            sock = sock_factory(fam, socket.SOCK_DGRAM, proto)
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES):
                return Result.broken(ping_permission_help())
            if exc.errno in _MONITOR_ERRNOS:
                return Result.broken(f"cannot open an ICMP socket: {exc.strerror or exc}")
            return Result.failed(f"cannot open an ICMP socket: {exc}")
        try:
            token = random.getrandbits(48).to_bytes(6, "big") + struct.pack("!d", time.time())
            seq = (attempt + 1) & 0xFFFF
            ident = random.getrandbits(16)        # the kernel overwrites this for ping sockets; we match on seq + payload
            sent_at = clock()
            try:
                sock.sendto(build_echo(v6, ident, seq, token), (addr, 0))
            except OSError as exc:
                if exc.errno in _UNREACHABLE_ERRNOS:
                    last = "host or network unreachable"
                    continue
                if exc.errno in _MONITOR_ERRNOS:
                    return Result.broken(f"cannot send ICMP: {exc.strerror or exc}")
                last = f"send failed: {exc}"
                continue
            deadline = sent_at + timeout
            while True:
                remaining = deadline - clock()
                if remaining <= 0:
                    last = "timed out"
                    break
                sock.settimeout(remaining)
                try:
                    data, _peer = sock.recvfrom(2048)
                except socket.timeout:
                    last = "timed out"
                    break
                except OSError as exc:
                    if exc.errno in _UNREACHABLE_ERRNOS:
                        last = "host or network unreachable"
                    else:
                        last = f"receive failed: {exc}"
                    break
                is_reply, rseq, payload = parse_reply(data, v6)
                if is_reply and rseq == seq and payload == token:        # not our packet (someone else's ping): ignore
                    return Result.good((clock() - sent_at) * 1000.0)
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return Result.failed(last)


# ------------------------------------------------------------------ TCP probe

def tcp_probe(host: str, port: int, timeout: float = 2.0, attempts: int = 1, *,
              connect=socket.create_connection, clock=time.monotonic) -> Result:
    last = "no answer"
    for _ in range(max(1, attempts)):
        started = clock()
        try:
            sock = connect((host, port), timeout)
        except socket.gaierror:
            return Result.failed(f"cannot resolve '{host}'")
        except socket.timeout:
            last = "timed out"
            continue
        except ConnectionRefusedError:
            last = f"connection refused on port {port}"
            continue
        except OSError as exc:
            if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                return Result.broken(f"cannot open a connection: {exc.strerror or exc}")
            if exc.errno in _UNREACHABLE_ERRNOS:
                last = "host or network unreachable"
            else:
                last = f"{exc.strerror or exc}"
            continue
        rtt = (clock() - started) * 1000.0
        try:
            sock.close()
        except OSError:
            pass
        return Result.good(rtt)
    return Result.failed(last)


# ------------------------------------------------------------------ dispatch / capability check

def probe(device: dict, cfg: dict, **kw) -> Result:
    """Run the device's check. Never raises: an unexpected exception is reported as a monitor error, not as DOWN."""
    try:
        if device["check_type"] == "tcp":
            return tcp_probe(device["host"], int(device["port"]), cfg["probe_timeout"], cfg["probe_attempts"], **kw)
        return icmp_probe(device["host"], cfg["probe_timeout"], cfg["probe_attempts"], **kw)
    except Exception as exc:  # noqa: BLE001
        return Result.broken(f"unexpected error while checking: {type(exc).__name__}: {exc}")


def icmp_permitted(sock_factory=socket.socket) -> tuple:
    """(ok, message): can this process open an unprivileged ICMP socket? (Used by health and the status page.)"""
    try:
        s = sock_factory(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            return False, ping_permission_help()
        return False, f"cannot open an ICMP socket: {exc.strerror or exc}"
    try:
        s.close()
    except OSError:
        pass
    return True, ""
