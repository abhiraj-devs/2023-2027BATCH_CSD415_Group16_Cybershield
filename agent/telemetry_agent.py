#!/usr/bin/env python3
"""
CyberShield AI - Lightweight Endpoint Network Telemetry Collector Agent

Collects real local NIC delta rates and active socket summaries via psutil
and posts them every 5 seconds to CyberShield's authenticated ingest route:
    POST <server>/api/network/ingest

Usage:
    pip install psutil requests
    export TELEMETRY_INGEST_KEY="your-secret-key"
    export CYBERSHIELD_URL="http://localhost:3000"
    python agent/telemetry_agent.py
"""

import os
import platform
import signal
import socket
import sys
import time
from typing import Dict, List

import psutil
import requests

SERVER_URL = os.environ.get("CYBERSHIELD_URL", "http://localhost:3000").rstrip("/")
INGEST_ENDPOINT = f"{SERVER_URL}/api/network/ingest"
INGEST_KEY = os.environ.get("TELEMETRY_INGEST_KEY", "").strip()
INTERVAL_SEC = max(2, int(os.environ.get("TELEMETRY_INTERVAL_SEC", "5")))
ENDPOINT_ID = os.environ.get("TELEMETRY_ENDPOINT_ID", f"agent-{socket.gethostname().lower()}")

running = True


def _handle_stop(signum, _frame):
    global running
    print(f"\n[CyberShield Agent] Received signal {signum}, shutting down gracefully...")
    running = False


def normalize_protocol(conn_type: int, port: int) -> str:
    if port in (443, 8443):
        return "HTTPS"
    if port in (80, 8080, 3000):
        return "HTTP"
    if port == 53:
        return "DNS"
    if port == 22:
        return "SSH"
    if conn_type == socket.SOCK_DGRAM:
        return "UDP"
    return "TCP"


def collect_connections() -> tuple[List[Dict], Dict[str, int], int, int]:
    rows: List[Dict] = []
    proto_counts: Dict[str, int] = {}
    listen_count = 0
    established_count = 0
    pid_names: Dict[int, str] = {}

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError):
        conns = []

    for c in conns:
        status = str(c.status or "").upper()
        if status == "LISTEN":
            listen_count += 1
            continue
        if status == "ESTABLISHED":
            established_count += 1

        if not c.raddr:
            continue
        remote_ip = getattr(c.raddr, "ip", None) or (c.raddr[0] if len(c.raddr) > 0 else "")
        remote_port = int(getattr(c.raddr, "port", 0) or (c.raddr[1] if len(c.raddr) > 1 else 0))
        if not remote_ip:
            continue

        proto = normalize_protocol(c.type, remote_port)
        proto_counts[proto] = proto_counts.get(proto, 0) + 1

        proc_name = ""
        if c.pid:
            if c.pid not in pid_names:
                try:
                    pid_names[c.pid] = psutil.Process(c.pid).name()[:48]
                except Exception:
                    pid_names[c.pid] = ""
            proc_name = pid_names[c.pid]

        rows.append(
            {
                "remoteIp": remote_ip,
                "remotePort": remote_port,
                "protocol": proto,
                "state": status or "ESTABLISHED",
                "processName": proc_name or None,
                "localIp": getattr(c.laddr, "ip", "") if c.laddr else "",
            }
        )

    return rows[:100], proto_counts, listen_count, established_count


def main() -> int:
    if not INGEST_KEY:
        print(
            "[CyberShield Agent] ERROR: TELEMETRY_INGEST_KEY environment variable is required.",
            file=sys.stderr,
        )
        return 1

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    hostname = socket.gethostname()
    plat = f"{platform.system()} {platform.release()}"
    print(f"[CyberShield Agent] Streaming {hostname} ({plat}) -> {INGEST_ENDPOINT} every {INTERVAL_SEC}s")

    prev = psutil.net_io_counters()
    prev_ts = time.monotonic()
    backoff = INTERVAL_SEC

    session = requests.Session()
    session.headers.update(
        {
            "Content-Type": "application/json",
            "X-Telemetry-Key": INGEST_KEY,
        }
    )

    while running:
        time.sleep(backoff)
        if not running:
            break

        now_ts = time.monotonic()
        elapsed = max(0.5, now_ts - prev_ts)
        curr = psutil.net_io_counters()

        delta_rx = curr.bytes_recv - prev.bytes_recv
        delta_tx = curr.bytes_sent - prev.bytes_sent
        delta_pkt = (curr.packets_recv - prev.packets_recv) + (curr.packets_sent - prev.packets_sent)
        prev = curr
        prev_ts = now_ts

        # Ignore counter reset/wraparound safely
        if delta_rx < 0 or delta_tx < 0:
            continue

        rx_mbps = round((delta_rx * 8) / (elapsed * 1_000_000), 3)
        tx_mbps = round((delta_tx * 8) / (elapsed * 1_000_000), 3)
        pps = max(0, int(delta_pkt / elapsed))

        connections, proto_counts, listen_count, established_count = collect_connections()
        payload = {
            "endpointId": ENDPOINT_ID,
            "hostname": hostname,
            "platform": plat,
            "rxMbps": rx_mbps,
            "txMbps": tx_mbps,
            "pps": pps,
            "activeConns": established_count + listen_count,
            "listenConns": listen_count,
            "establishedConns": established_count,
            "protocols": [{"protocol": k, "count": v} for k, v in proto_counts.items()],
            "connections": connections,
        }

        try:
            resp = session.post(INGEST_ENDPOINT, json=payload, timeout=5)
            if resp.status_code == 200:
                backoff = INTERVAL_SEC
                data = resp.json().get("data", {})
                print(
                    f"[OK] rx={rx_mbps:.2f} Mbps tx={tx_mbps:.2f} Mbps pps={pps} "
                    f"conns={len(connections)} anomalies={data.get('anomaliesTriggered', 0)}"
                )
            else:
                backoff = min(backoff * 2, 60)
                print(f"[WARN] HTTP {resp.status_code}: {resp.text[:140]} (retrying in {backoff}s)")
        except requests.RequestException as exc:
            backoff = min(backoff * 2, 60)
            print(f"[WARN] Network error: {exc} (retrying in {backoff}s)")

    session.close()
    print("[CyberShield Agent] Stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
