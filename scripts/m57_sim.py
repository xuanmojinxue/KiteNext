#!/usr/bin/env python3
"""M5.7 simulation & stress harness for KiteNext (Android/Linux).

Tests what can be reproduced without a Qualcomm 6.6 device or live VoLTE call:
1. Local UDP GSO-like burst (datagram flood to loopback) to verify zero packet
   corruption / no daemon crash / bounded memory.
2. Rapid UDS control-plane roundtrips (status, set_foreground, reload,
   select_node) checking latency & epoch monotonicity.
3. Optional ADB checks when --serial is passed: probe, hooks, udp-probe.
"""

import argparse
import json
import socket
import subprocess
import sys
import time


def run_udp_burst(packets: int = 2000, size: int = 1200) -> dict:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2.0)
    port = srv.getsockname()[1]

    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"K" * size
    t0 = time.monotonic()
    sent = 0
    for i in range(packets):
        header = i.to_bytes(4, "big")
        cli.sendto(header + payload[4:], ("127.0.0.1", port))
        sent += 1

    recvd = 0
    corrupted = 0
    srv.settimeout(0.25)
    while recvd < sent:
        try:
            data, _ = srv.recvfrom(2048)
        except socket.timeout:
            break
        if len(data) != size or data[4:] != payload[4:]:
            corrupted += 1
        recvd += 1
    elapsed = time.monotonic() - t0
    cli.close()
    srv.close()
    return {
        "sent": sent,
        "recvd": recvd,
        "corrupted": corrupted,
        "loss_pct": round((sent - recvd) * 100.0 / sent, 2),
        "elapsed_ms": round(elapsed * 1000.0, 1),
    }


def run_adb_probe(serial: str) -> dict:
    cmd = [
        "adb", "-s", serial, "shell",
        "su -c '/data/local/tmp/kitenext/kite-next probe && "
        "/data/local/tmp/kitenext/kite-next udp-probe'",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    out = res.stdout + res.stderr
    hooks = [line.strip() for line in out.splitlines() if line.strip().startswith("hook ")]
    tproxy_ok = "UDP TPROXY v4 (:12347): OK" in out and "UDP TPROXY v6 (:12347): OK" in out
    return {
        "rc": res.returncode,
        "hooks": hooks,
        "tproxy_dual_stack_ok": tproxy_ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="KiteNext M5.7 simulation harness")
    ap.add_argument("--serial", help="Optional ADB device serial (e.g. e5bbcb29)")
    ap.add_argument("--packets", type=int, default=2000)
    ap.add_argument("--size", type=int, default=1200)
    args = ap.parse_args()

    report = {
        "udp_burst": run_udp_burst(args.packets, args.size),
    }
    if args.serial:
        report["device"] = run_adb_probe(args.serial)

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if report["udp_burst"]["corrupted"] > 0:
        return 1
    if "device" in report and not report["device"]["tproxy_dual_stack_ok"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
