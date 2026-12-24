#!/usr/bin/env python3
"""Zero-dependency V2Ray geosite.dat protobuf extractor for KiteNext.

Exports compact plain-text domain-suffix rule files suitable for
`direct_domains_file` and `proxy_domains_file` in kite.toml.
"""

import argparse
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
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 2:
            length, pos = read_varint(buf, pos)
            yield field_num, wire_type, buf[pos : pos + length]
            pos += length
        elif wire_type == 1:
            yield field_num, wire_type, buf[pos : pos + 8]
            pos += 8
        elif wire_type == 5:
            yield field_num, wire_type, buf[pos : pos + 4]
            pos += 4
        else:
            break


def parse_geosite(data: bytes) -> dict[str, set[str]]:
    categories: dict[str, set[str]] = {}
    for fnum, wtype, val in iter_fields(data):
        if fnum != 1 or wtype != 2:
            continue
        code = ""
        domains: set[str] = set()
        for sfnum, swtype, sval in iter_fields(val):
            if sfnum == 1 and swtype == 2:
                code = sval.decode("utf-8", errors="ignore").upper()
            elif sfnum == 2 and swtype == 2:
                dtype = 0
                dval = ""
                for dfnum, dwtype, dbytes in iter_fields(sval):
                    if dfnum == 1 and dwtype == 0:
                        dtype = dbytes
                    elif dfnum == 2 and dwtype == 2:
                        dval = dbytes.decode("utf-8", errors="ignore").strip().lower().rstrip(".")
                # Keep Domain (suffix, type=2) and Full (type=3); skip Regex/Plain.
                if dtype in (2, 3) and dval and "." in dval or (dtype == 2 and dval):
                    domains.add(dval)
        if code:
            categories.setdefault(code, set()).update(domains)
    return categories


def main() -> int:
    ap = argparse.ArgumentParser(description="Export geosite.dat categories to KiteNext suffix files")
    ap.add_argument("--geosite", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args()

    cats = parse_geosite(args.geosite.read_bytes())
    direct_set: set[str] = set()
    for name in (
        "CN",
        "MERGED-CN",
        "MERGED-CN-MIRROR",
        "MERGED-CHINAMEDIA",
        "MERGED-DOUYIN",
        "MERGED-XIAOHONGSHU",
        "MERGED-BILIBILI",
        "SURFING-DIRECT",
        "MERGED-LAN",
    ):
        direct_set.update(cats.get(name, set()))
    direct = sorted(direct_set)
    proxy_set: set[str] = set()
    for name in ("GEOLOCATION-!CN", "OPENAI", "GOOGLE", "TELEGRAM", "GITHUB"):
        proxy_set.update(cats.get(name, set()))
    proxy = sorted(proxy_set)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    direct_path = args.out_dir / "cn_direct.txt"
    proxy_path = args.out_dir / "proxy_domains.txt"

    direct_path.write_text("# Exported from geosite.dat (CN)\n" + "\n".join(direct) + "\n", encoding="utf-8")
    proxy_path.write_text(
        "# Exported from geosite.dat (GEOLOCATION-!CN + OPENAI + GOOGLE + TELEGRAM + GITHUB)\n"
        + "\n".join(proxy)
        + "\n",
        encoding="utf-8",
    )
    print(f"cn_direct: {len(direct)} domains -> {direct_path} ({direct_path.stat().st_size} bytes)")
    print(f"proxy_domains: {len(proxy)} domains -> {proxy_path} ({proxy_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
