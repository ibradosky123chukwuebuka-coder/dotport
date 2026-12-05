#!/usr/bin/env python3
"""
dotport — TCP port scanner with stealth-friendly pacing.

Features:
  * Named port presets (common, web, remote, db, top100)
  * Randomizable scan order
  * Timing distributions: uniform, human, clustered
  * Repeat-interval runs (--repeat-prob) and explicit cycles (--interval-cycle)
  * Global rate limiting (--rate) via a shared PacePlanner
  * Per-probe fixed delay and random jitter
  * Protocol-appropriate first packets (--linger) to defeat DPI-only detectors
  * JSON result output

Legal use only: scan systems you own or have explicit written permission to test.
"""

import argparse
import json
import os
import random
import signal
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# =====================================================================
# Port presets
# =====================================================================
PORT_PRESETS = {
    "common": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
               993, 995, 1723, 3306, 3389, 5900, 8080],
    "web":    [80, 443, 8000, 8008, 8080, 8443, 8888, 9000],
    "remote": [22, 23, 2222, 3389, 5900, 5901],
    "db":     [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017],
    "top100": [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106,
               110, 111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427,
               443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587,
               631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
               1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
               2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
               5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
               6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
               9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156,
               49157],
}

COMMON_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 143: "imap", 443: "https",
    445: "microsoft-ds", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb",
}
# =====================================================================
# Graceful shutdown
# =====================================================================
_shutdown_requested = False
_shutdown_event = threading.Event()


def _request_shutdown(signum, frame):
    global _shutdown_requested
    _shutdown_requested = True
    _shutdown_event.set()
    print("\n[!] Interrupted — finishing in-flight scans...", file=sys.stderr)


# =====================================================================
# PacePlanner — global inter-arrival scheduler
# =====================================================================
class PacePlanner:
    """
    Thread-safe pacing scheduler.

    Each worker calls schedule_next() and receives (wait_seconds, interval).
    The internal lock only covers arithmetic; the actual sleep happens in
    the worker, so threads pace independently even under one schedule.

    Patterns:
        uniform   — base_interval * uniform(0.5, 1.5)
        human     — 60% mean 0.2s, 30% mean 2s, 10% mean 15s
        clustered — bursts of N fast probes (~50–150ms) + ~3s pauses
    repeat_prob — with probability P, reuse the previous interval exactly,
                  producing natural runs like 0.4,0.4,0.4,1.9,1.9,0.4,...
    interval_cycle — explicit list; overrides pattern+rate; cycles verbatim.
    """
  def init(self, rate=None, pattern="uniform", repeat_prob=0.0,
                 interval_cycle=None, burst_size=6):
        self.lock = threading.Lock()
        self.base_interval = (1.0 / rate) if rate else 0.0
        self.pattern = pattern
        self.repeat_prob = repeat_prob
        self.interval_cycle = interval_cycle or []
        self.burst_size = burst_size
        self._burst_remaining = 0
        self._cycle_idx = 0
        self._last_interval = None
        self.next_time = time.monotonic()

    def _draw(self):
        if self.interval_cycle:
            v = self.interval_cycle[self._cycle_idx % len(self.interval_cycle)]
            self._cycle_idx += 1
            return v
        if self._last_interval is not None and random.random() < self.repeat_prob:
            return self._last_interval
        if self.pattern == "uniform":
            return (self.base_interval * random.uniform(0.5, 1.5)
                    if self.base_interval > 0 else 0.0)
        if self.pattern == "human":
            r = random.random()
            if r < 0.60:
                return random.expovariate(1 / 0.20)
            if r < 0.90:
                return random.expovariate(1 / 2.0)
            return random.expovariate(1 / 15.0)
        if self.pattern == "clustered":
            if self._burst_remaining > 0:
                self._burst_remaining -= 1
                return random.uniform(0.02, 0.15)
            self._burst_remaining = max(1, self.burst_size - 1)
            return random.expovariate(1 / 3.0)
        return self.base_interval

    def schedule_next(self):
        with self.lock:
            interval = self._draw()
            self._last_interval = interval
            now = time.monotonic()
            scheduled = max(now, self.next_time)
            self.next_time = scheduled + interval
            return (scheduled - now, interval)


# =====================================================================
# Protocol probes for --linger
# =====================================================================
def _tls_hello():
    """Minimal well-formed TLS 1.2 ClientHello with random client random."""
    rnd = os.urandom(32)
    body = (b"\x03\x03" + rnd +
            b"\x00" +               # session_id_len = 0
            b"\x00\x02\x00\x2f" +   # 1 cipher: TLS_RSA_WITH_AES_128_CBC_SHA
            b"\x01\x00" +           # comp methods: [null]
            b"\x00\x00")            # extensions_len = 0
    hs = b"\x01" + len(body).to_bytes(2, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def app_probe(sock, port):
    """Send a protocol-appropriate first message; ignore errors."""
    if port == 22:
        payload = b"SSH-2.0-OpenSSH_8.9\r\n"
    elif port == 80 or port == 8080 or port == 8000:
        payload = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"
    elif port == 443 or port == 8443:
        payload = _tls_hello()
    elif port in (21, 25, 110, 143):
        payload = b""  # server speaks first
    else:
        payload = b""
    if payload:
        try:
            sock.sendall(payload)
        except OSError:
            pass
          # =====================================================================
# Core scan
# =====================================================================
def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        raise SystemExit(f"[!] Could not resolve host '{host}': {e}")


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return COMMON_SERVICES.get(port, "unknown")


def scan_port(ip, port, timeout, *, jitter_max=0.0, delay=0.0,
              planner=None, linger=0.0):
    if _shutdown_requested:
        return (port, "skipped", "")

    if planner is not None:
        wait, _ = planner.schedule_next()
        if wait > 0 and _shutdown_event.wait(timeout=wait):
            return (port, "skipped", "")

    if delay > 0 and _shutdown_event.wait(timeout=delay):
        return (port, "skipped", "")
    if jitter_max > 0:
        if _shutdown_event.wait(timeout=random.uniform(0, jitter_max)):
            return (port, "skipped", "")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        if err == 0:
            if linger > 0:
                app_probe(sock, port)
                try:
                    sock.settimeout(min(1.0, timeout))
                    sock.recv(1024)
                except (socket.timeout, OSError):
                    pass
                _shutdown_event.wait(
                    timeout=random.uniform(0.3 * linger, linger))
            return (port, "open", service_name(port))
        if err in (111, 10061):
            return (port, "closed", "")
        if err in (110, 10060):
            return (port, "filtered", "")
        return (port, "error", f"errno={err}")
    except socket.timeout:
        return (port, "filtered", "")
    except OSError as e:
        return (port, "error", str(e))
    finally:
        sock.close()


def parse_ports(spec):
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            lo, hi = int(lo), int(hi)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"Invalid range: {chunk}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(chunk)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("No ports to scan")
    return sorted(ports)
  # =====================================================================
# Orchestration
# =====================================================================
def run_scan(host, ports, workers, timeout, *, randomize=False,
             jitter=0.0, delay=0.0, planner=None, linger=0.0,
             verbose=False):
    ip = resolve_host(host)
    open_ports = []

    scan_order = list(ports)
    if randomize:
        random.shuffle(scan_order)

    start_time = time.time()
    print(f"[*] dotport scanning {host} ({ip})")
    print(f"[*] Ports: {len(ports)}  |  Threads: {workers}  |  Timeout: {timeout}s")

    extras = []
    if randomize:                   extras.append("randomized")
    if planner:                     extras.append(f"pattern={planner.pattern}")
    if planner and planner.repeat_prob:
                                    extras.append(f"repeat_p={planner.repeat_prob}")
    if planner and planner.interval_cycle:
                                    extras.append(f"cycle[{len(planner.interval_cycle)}]")
    if jitter:                      extras.append(f"jitter≤{jitter}s")
    if delay:                       extras.append(f"delay={delay}s")
    if linger:                      extras.append(f"linger≤{linger}s")
    if extras:
        print(f"[*] Stealth: {', '.join(extras)}")
    print(f"[*] Started at {datetime.now().strftime('%H:%M:%S')}\n")

    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {
                ex.submit(scan_port, ip, p, timeout,
                          jitter_max=jitter, delay=delay,
                          planner=planner, linger=linger): p
                for p in scan_order
            }
            for fut in as_completed(futures):
                port, state, info = fut.result()
                if state == "open":
                    open_ports.append((port, info))
                    print(f"  [+] {port:>5}/tcp  OPEN     {info}")
                elif state == "filtered":
                    print(f"  [?] {port:>5}/tcp  filtered")
                elif state == "closed" and verbose:
                    print(f"  [.] {port:>5}/tcp  closed")
                if _shutdown_requested:
                    for f in futures:
                        f.cancel()
                    break
    except KeyboardInterrupt:
        _request_shutdown(signal.SIGINT, None)

    elapsed = time.time() - start_time
    print(f"\n[*] Done in {elapsed:.2f}s — {len(open_ports)} open port(s)")
    return ip, open_ports, elapsed


def save_results(host, ip, open_ports, elapsed, output_file):
    payload = {
        "host": host, "ip": ip,
        "timestamp": datetime.now().isoformat(),
        "elapsed_seconds": round(elapsed, 2),
        "open_ports": [{"port": p, "service": s} for p, s in open_ports],
    }
    with open(output_file, "w") as f:
        json.dump(payload, f, indent=2)
    print(f"[*] Results written to {output_file}")
  # =====================================================================
# CLI
# =====================================================================
def build_argparser():
    p = argparse.ArgumentParser(
        prog="dotport",
        description="dotport — TCP port scanner with stealth-friendly pacing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  dotport 127.0.0.1
  dotport example.com --preset web
  dotport example.com --preset top100 --randomize --pattern human --repeat-prob 0.4
  dotport example.com -p 1-1024 --randomize --jitter 2 --rate 5
  dotport example.com --preset web --linger 0.8 -o web.json
""",
    )
    p.add_argument("host", help="Target hostname or IP")
    p.add_argument("-p", "--ports", default=None,
                   help="Port spec: '80,443' or '1-1000' or a mix (default: 1-1024)")
    p.add_argument("--preset", choices=sorted(PORT_PRESETS.keys()),
                   help="Use a named port preset (overrides -p)")
    p.add_argument("-t", "--threads", type=int, default=None,
                   help="Worker threads (default: 200, auto-sized with pacing)")
    p.add_argument("-T", "--timeout", type=float, default=0.5,
                   help="Per-port timeout in seconds (default: 0.5)")

    s = p.add_argument_group("stealth / pacing")
    s.add_argument("--randomize", action="store_true",
                   help="Shuffle port order before scanning")
    s.add_argument("--pattern", choices=["uniform", "human", "clustered"],
                   default="uniform",
                   help="Timing distribution (default: uniform)")
    s.add_argument("--repeat-prob", type=float, default=0.0, metavar="P",
                   help="Probability of reusing the previous interval (0–1)")
    s.add_argument("--interval-cycle", metavar="LIST",
                   help="Explicit repeating intervals, e.g. '0.4,0.4,2.0'")
    s.add_argument("--jitter", type=float, default=0.0, metavar="SECS",
                   help="Random 0..SECS sleep before each probe")
    s.add_argument("--delay", type=float, default=0.0, metavar="SECS",
                   help="Fixed SECS sleep before each probe (per worker)")
    s.add_argument("--rate", type=float, default=None, metavar="N",
                   help="Global cap: max N probes/sec (uniform pattern only)")
    s.add_argument("--linger", type=float, default=0.0, metavar="SECS",
                   help="Hold open ports briefly + send protocol probe")

    p.add_argument("-v", "--verbose", action="store_true",
                   help="Show closed ports too")
    p.add_argument("-o", "--output", help="Save results to JSON file")
    return p


def main(argv=None):
    # Only install signal handlers when running as CLI
    signal.signal(signal.SIGINT, _request_shutdown)
    signal.signal(signal.SIGTERM, _request_shutdown)

    parser = build_argparser()
    args = parser.parse_args(argv)
  # ----- resolve ports -----
    if args.preset:
        ports = sorted(PORT_PRESETS[args.preset])
    elif args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            parser.error(str(e))
    else:
        ports = list(range(1, 1025))

    # ----- planner selection -----
    use_planner = bool(args.rate is not None
                       or args.pattern != "uniform"
                       or args.repeat_prob > 0
                       or args.interval_cycle)

    planner = None
    if use_planner:
        cycle = None
        if args.interval_cycle:
            try:
                cycle = [float(x) for x in args.interval_cycle.split(",")]
            except ValueError:
                parser.error("--interval-cycle must be comma-separated numbers")
            if any(v < 0 for v in cycle):
                parser.error("--interval-cycle values must be >= 0")
        if args.rate and (args.pattern != "uniform" or args.interval_cycle):
            print("[!] Note: --rate is approximated when a non-uniform "
                  "pattern or explicit cycle is set", file=sys.stderr)
        planner = PacePlanner(rate=args.rate, pattern=args.pattern,
                              repeat_prob=args.repeat_prob,
                              interval_cycle=cycle)

    # ----- thread auto-sizing -----
    if args.threads is None:
        if args.rate:
            args.threads = max(2, min(50, int(args.rate * 2)))
        elif planner is not None:
            args.threads = 10
        else:
            args.threads = 200

    # ----- validation -----
    if not (1 <= args.threads <= 2000):
        parser.error("--threads must be between 1 and 2000")
    if not (0.05 <= args.timeout <= 30):
        parser.error("--timeout must be between 0.05 and 30 seconds")
    if args.rate is not None and args.rate <= 0:
        parser.error("--rate must be > 0")
    if args.jitter < 0 or args.delay < 0 or args.linger < 0:
        parser.error("--jitter, --delay, --linger must be >= 0")
    if args.linger and not args.preset and len(ports) > 50:
        print("[!] Warning: --linger with many ports holds one thread per "
              "open port; consider a --preset or smaller -p range",
              file=sys.stderr)
    if args.rate and args.threads > args.rate * 10:
        print(f"[!] Note: {args.threads} threads with --rate {args.rate} "
              f"wastes memory; consider -t {int(args.rate * 2)}",
              file=sys.stderr)

    ip, open_ports, elapsed = run_scan(
        args.host, ports, args.threads, args.timeout,
        randomize=args.randomize,
        jitter=args.jitter,
        delay=args.delay,
        planner=planner,
        linger=args.linger,
        verbose=args.verbose,
    )

    if args.output:
        save_results(args.host, ip, open_ports, elapsed, args.output)

    sys.exit(0 if open_ports else 1)


if name == "main":
    main()
