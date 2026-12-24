#!/usr/bin/env python3
"""Zero-dependency V2Ray geoip.dat protobuf extractor for KiteNext.

Exports CN + PRIVATE CIDRs into a compact text file (`cn_cidrs.txt`) that
`kite-next` loads directly into eBPF `DIRECT_V4` / `DIRECT_V6` LPM tries.
"""

import argparse
import ipaddress
from pathlib import Path


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def iter_fields(buf: bytes):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = read_varint(buf, pos)
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            val, pos = read_varint(buf, pos)
            yield fnum, wtype, val
        elif wtype == 2:
            length, pos = read_varint(buf, pos)
            yield fnum, wtype, buf[pos : pos + length]
            pos += length
        elif wtype == 1:
            yield fnum, wtype, buf[pos : pos + 8]
            pos += 8
        elif wtype == 5:
            yield fnum, wtype, buf[pos : pos + 4]
            pos += 4
        else:
            break


def parse_geoip(data: bytes, wanted: set[str]) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    for fnum, wtype, val in iter_fields(data):
        if fnum != 1 or wtype != 2:
            continue
        code = ""
        cidrs: list[tuple[bytes, int]] = []
        for sfnum, swtype, sval in iter_fields(val):
            if sfnum == 1 and swtype == 2:
                code = sval.decode("utf-8", errors="ignore").upper()
            elif sfnum == 2 and swtype == 2:
                ip_bytes = b""
                prefix = 0
                for cfnum, cwtype, cval in iter_fields(sval):
                    if cfnum == 1 and cwtype == 2:
                        ip_bytes = cval
                    elif cfnum == 2 and cwtype == 0:
                        prefix = cval
                if ip_bytes:
                    cidrs.append((ip_bytes, prefix))
        if code in wanted:
            for ip_bytes, prefix in cidrs:
                if len(ip_bytes) == 4 and prefix <= 32:
                    v4.append(f"{ipaddress.IPv4Address(ip_bytes)}/{prefix}")
                elif len(ip_bytes) == 16 and prefix <= 128:
                    v6.append(f"{ipaddress.IPv6Address(ip_bytes)}/{prefix}")
    return sorted(set(v4)), sorted(set(v6))


def main() -> int:
    ap = argparse.ArgumentParser(description="Export geoip.dat CN CIDRs for KiteNext eBPF LPM")
    ap.add_argument("--geoip", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    v4, v6 = parse_geoip(args.geoip.read_bytes(), {"CN", "MERGED-BILIBILI-IP"})
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        "# Exported from geoip.dat (CN + MERGED-BILIBILI-IP)\n"
        + "\n".join(v4 + v6)
        + "\n",
        encoding="utf-8",
    )
    print(f"cn_cidrs: v4={len(v4)} v6={len(v6)} total={len(v4)+len(v6)} -> {args.out} ({args.out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
