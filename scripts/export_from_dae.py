#!/usr/bin/env python3
"""Read-only exporter from KiteLinux (config.dae + geosite.dat + geoip.dat)
to KiteNext desktop TOML + plain-text suffix/CIDR rule files.

Never modifies config.dae or kite-core; never prints secrets, URLs, UUIDs,
or passwords.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import os
import pathlib
import re
import sys
import urllib.parse
import urllib.request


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
        field_no = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            val, pos = read_varint(buf, pos)
            yield field_no, 0, val
        elif wire_type == 2:
            ln, pos = read_varint(buf, pos)
            yield field_no, 2, buf[pos : pos + ln]
            pos += ln
        elif wire_type == 1:
            pos += 8
        elif wire_type == 5:
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire_type}")


def parse_geosite(path: pathlib.Path, want_tags: set[str]) -> dict[str, list[str]]:
    raw = path.read_bytes()
    want_upper = {t.upper() for t in want_tags}
    out: dict[str, list[str]] = {}
    for fno, wt, val in iter_fields(raw):
        if fno != 1 or wt != 2:
            continue
        code = ""
        domains: list[str] = []
        for gf, gwt, gval in iter_fields(val):
            if gf == 1 and gwt == 2:
                code = gval.decode("utf-8", errors="ignore").upper()
                if code not in want_upper:
                    break
            elif gf == 2 and gwt == 2 and code in want_upper:
                dtype = 0
                dval = ""
                for df, dwt, dpart in iter_fields(gval):
                    if df == 1 and dwt == 0:
                        dtype = dpart
                    elif df == 2 and dwt == 2:
                        dval = dpart.decode("utf-8", errors="ignore").strip().lower()
                # RootDomain (2) or Full (3) are exact suffix/host matches safe for DomainRules.
                if dtype in (2, 3) and dval and not any(c in dval for c in "*?^$()[]\\"):
                    domains.append(dval.lstrip(".").rstrip("."))
        if code in want_upper:
            out[code] = domains
    return out


def parse_geoip(path: pathlib.Path, want_tags: set[str]) -> dict[str, list[str]]:
    raw = path.read_bytes()
    want_upper = {t.upper() for t in want_tags}
    out: dict[str, list[str]] = {}
    for fno, wt, val in iter_fields(raw):
        if fno != 1 or wt != 2:
            continue
        code = ""
        cidrs: list[str] = []
        for gf, gwt, gval in iter_fields(val):
            if gf == 1 and gwt == 2:
                code = gval.decode("utf-8", errors="ignore").upper()
                if code not in want_upper:
                    break
            elif gf == 2 and gwt == 2 and code in want_upper:
                ip_b = b""
                prefix = 0
                for cf, cwt, cval in iter_fields(gval):
                    if cf == 1 and cwt == 2:
                        ip_b = cval
                    elif cf == 2 and cwt == 0:
                        prefix = cval
                if len(ip_b) in (4, 16):
                    ip = ipaddress.ip_address(ip_b)
                    cidrs.append(f"{ip}/{prefix}")
        if code in want_upper:
            out[code] = cidrs
    return out


def extract_suffixes_from_line(text: str, marker: str) -> list[str]:
    m = re.search(rf"{marker}\(([^)]*)\)", text)
    if not m:
        return []
    return re.findall(r"suffix:([A-Za-z0-9._-]+)", m.group(1))


def toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_hy2_uri(uri: str) -> dict | None:
    if not (uri.startswith("hysteria2://") or uri.startswith("hy2://")):
        return None
    u = urllib.parse.urlparse(uri)
    if not u.hostname or not u.port or u.username is None:
        return None
    q = urllib.parse.parse_qs(u.query)
    obfs_pw = None
    if q.get("obfs", [""])[0].lower() == "salamander":
        obfs_pw = q.get("obfs-password", [None])[0]
    insecure = q.get("insecure", ["0"])[0].lower() in ("1", "true", "yes")
    name = urllib.parse.unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    return {
        "name": name,
        "server": u.hostname,
        "port": u.port,
        "password": urllib.parse.unquote(u.username),
        "sni": q.get("sni", [None])[0],
        "obfs_password": obfs_pw,
        "insecure": insecure,
    }


def parse_vless_reality_uri(uri: str) -> dict | None:
    if not uri.startswith("vless://"):
        return None
    u = urllib.parse.urlparse(uri)
    if not u.hostname or not u.port or not u.username:
        return None
    q = urllib.parse.parse_qs(u.query)
    if q.get("security", [""])[0].lower() != "reality":
        return None
    pbk = q.get("pbk", [""])[0].strip()
    if not pbk:
        return None
    name = urllib.parse.unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    return {
        "name": name,
        "server": u.hostname,
        "port": u.port,
        "uuid": urllib.parse.unquote(u.username),
        "sni": q.get("sni", [u.hostname])[0],
        "pbk": pbk,
        "sid": q.get("sid", [""])[0],
        "flow": q.get("flow", [None])[0],
        "fp": q.get("fp", [None])[0],
    }


def fetch_subscription_nodes(config_text: str) -> tuple[list[dict], list[dict], list[str]]:
    m_sub = re.search(r"subscription\s*\{(.*?)\}", config_text, re.S)
    if not m_sub:
        return [], [], []
    urls = re.findall(r"['\"](https?://[^'\"]+)['\"]", m_sub.group(1))
    hy2_nodes: list[dict] = []
    vless_nodes: list[dict] = []
    skipped: list[str] = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url in urls:
        req = urllib.request.Request(url, headers={"User-Agent": "KiteNext-Export/1.0"})
        with opener.open(req, timeout=15) as r:
            body = r.read().decode("utf-8", errors="replace").strip()
        if "://" not in body:
            padded = body + "=" * ((4 - len(body) % 4) % 4)
            try:
                body = base64.b64decode(padded).decode("utf-8", errors="replace")
            except Exception:
                pass
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("hysteria2://", "hy2://")):
                n = parse_hy2_uri(line)
                if n:
                    hy2_nodes.append(n)
            elif line.startswith("vless://"):
                n = parse_vless_reality_uri(line)
                if n:
                    vless_nodes.append(n)
                else:
                    skipped.append("vless(non-reality)")
            elif "://" in line:
                skipped.append(line.split("://", 1)[0])
    return hy2_nodes, vless_nodes, skipped


def write_unique_lines(path: pathlib.Path, items: list[str]) -> int:
    seen: set[str] = set()
    uniq: list[str] = []
    for item in items:
        norm = item.strip().lower()
        if norm and norm not in seen:
            seen.add(norm)
            uniq.append(norm)
    path.write_text("\n".join(uniq) + ("\n" if uniq else ""), encoding="utf-8")
    return len(uniq)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="/home/xuanmojinxue/KiteLinux/config/config.dae")
    ap.add_argument("--data-dir", default="/home/xuanmojinxue/KiteLinux/data")
    ap.add_argument("--out-dir", default="/home/xuanmojinxue/KiteLinux/next")
    ap.add_argument("--sg-keyword", nargs="+", default=["SG", "新加坡"])
    ap.add_argument("--fetch-nodes", action="store_true")
    ap.add_argument("--default-node", default="")
    args = ap.parse_args()

    cfg_path = pathlib.Path(args.config)
    data_dir = pathlib.Path(args.data_dir)
    out_dir = pathlib.Path(args.out_dir)
    rules_dir = out_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)

    cfg_text = cfg_path.read_text(encoding="utf-8")

    direct_gs_tags = {
        "merged-lan",
        "surfing-direct",
        "merged-cn-mirror",
        "merged-chinamedia",
        "merged-douyin",
        "merged-xiaohongshu",
        "merged-bilibili",
        "merged-cn",
    }
    meta_gs_tags = {"merged-meta"}
    block_gs_tags = {"merged-ads", "merged-webrtc"}
    gs = parse_geosite(data_dir / "geosite.dat", direct_gs_tags | meta_gs_tags | block_gs_tags)

    direct_gi_tags = {"private", "merged-lan-ip", "merged-bilibili-ip", "cn"}
    meta_gi_tags = {"merged-meta-ip"}
    gi = parse_geoip(data_dir / "geoip.dat", direct_gi_tags | meta_gi_tags)

    # Extra inline rules mirroring config.dae
    douyin_inline = [
        "vegslb.com", "idouyinvod.com", "byte008.com", "tdnsvod1.cn",
        "bdurl.net", "bytegecko.com", "byteeffecttos.com", "zijieapi.com",
        "byteimg.com", "starrydyn.com", "sjxydc.com", "smtcdns.com",
        "bytednsdoc.com", "bytecdn.cn", "bytegslb.com", "volcgslb.com",
        "pstatp.com", "alidns.com", "doh.pub",
    ]
    binance_direct = [
        "binance.com", "binance.info", "binance.me", "bnbstatic.com",
        "bntrace.com", "bscdnweb.com", "saasexch.com", "saasexch.info",
        "saasexch.co", "saasexch.cc", "binancezh.com", "forter.com",
        "appsflyersdk.com",
    ]
    proxy_domains = [
        "xuanmojinxue.com",
        "google.com", "googleapis.com", "googleapis.cn", "gstatic.cn",
        "google.cn", "googleusercontent.com", "gstatic.com", "ggpht.com",
        "gvt1.com", "gvt2.com", "gvt3.com", "xn--ngstr-lra8j.com",
        "googlezip.net", "1e100.net", "android.com", "youtube.com",
        "googlevideo.com", "ytimg.com", "youtu.be",
        "whoami.akamai.net", "akahelp.net", "akamai.net",
        "dnsleaktest.com", "ipleak.net", "bash.ws", "browserleaks.com",
    ]
    quic_block_domains = [
        "google.com", "googleapis.com", "googleapis.cn", "gstatic.cn",
        "google.cn", "googleusercontent.com", "gstatic.com", "ggpht.com",
        "gvt1.com", "gvt2.com", "gvt3.com", "xn--ngstr-lra8j.com",
        "youtube.com", "googlevideo.com", "ytimg.com", "1e100.net",
    ]

    direct_domains: list[str] = list(douyin_inline) + list(binance_direct)
    for tag in sorted(direct_gs_tags):
        direct_domains.extend(gs.get(tag.upper(), []))
    # Never let geosite re-add leak-test / proxy domains into direct_domains.
    proxy_set = set(proxy_domains)
    direct_domains = [d for d in direct_domains if d not in proxy_set]

    meta_domains: list[str] = list(gs.get("MERGED-META", []))
    block_domains: list[str] = []
    for tag in sorted(block_gs_tags):
        block_domains.extend(gs.get(tag.upper(), []))
    # Never block explicit proxy / DNS leak-test domains (e.g. merged-webrtc contains whoami.akamai.net).
    block_domains = [d for d in block_domains if d not in proxy_set]

    direct_cidrs: list[str] = ["100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"]
    for tag in sorted(direct_gi_tags):
        direct_cidrs.extend(gi.get(tag.upper(), []))
    meta_cidrs: list[str] = list(gi.get("MERGED-META-IP", []))

    c_direct_d = write_unique_lines(rules_dir / "direct_domains.txt", direct_domains)
    c_proxy_d = write_unique_lines(rules_dir / "proxy_domains.txt", proxy_domains)
    c_meta_d = write_unique_lines(rules_dir / "meta_domains.txt", meta_domains)
    c_meta_c = write_unique_lines(rules_dir / "meta_cidrs.txt", meta_cidrs)
    c_block_d = write_unique_lines(rules_dir / "block_domains.txt", block_domains)
    c_quic_d = write_unique_lines(rules_dir / "quic_block_domains.txt", quic_block_domains)
    c_direct_c = write_unique_lines(rules_dir / "direct_cidrs.txt", direct_cidrs)

    print(
        f"exported rules: direct_domains={c_direct_d}, proxy_domains={c_proxy_d}, "
        f"meta_domains={c_meta_d}, meta_cidrs={c_meta_c}, "
        f"block_domains={c_block_d}, quic_block={c_quic_d}, direct_cidrs={c_direct_c}"
    )

    hy2_nodes: list[dict] = []
    vless_nodes: list[dict] = []
    skipped: list[str] = []
    if args.fetch_nodes:
        hy2_nodes, vless_nodes, skipped = fetch_subscription_nodes(cfg_text)
        print(
            f"fetched nodes: hy2={len(hy2_nodes)}, vless_reality={len(vless_nodes)}, "
            f"skipped={skipped}"
        )

    all_names = [n["name"] for n in hy2_nodes] + [n["name"] for n in vless_nodes]
    sg_node = next(
        (name for name in all_names if any(k in name for k in args.sg_keyword)),
        "",
    )
    print(f"node_names={all_names}")
    print(f"meta_pinned_sg={sg_node or '<none>'}")

    lines = [
        "[listen]",
        "tcp_port = 0",
        "udp_port = 0",
        "udp_tproxy = true",
        'mode = "tproxy"',
        "",
        "[control]",
        'uds_path = "/run/kite-next/ctl.sock"',
        'abstract_name = ""',
        "allowed_uids = [1000]",
        "",
        "[policy]",
        'direct_processes = ["dnsmasq", "systemd-resolved", "NetworkManager", "dae", "kite-core", "kite-next", "wechat", "qq", "linuxqq", "baidunetdisk", "wemeetapp"]',
        "direct_cn_defaults = false",
        f'direct_domains_file = {toml_str(str(rules_dir / "direct_domains.txt"))}',
        f'proxy_domains_file = {toml_str(str(rules_dir / "proxy_domains.txt"))}',
        f'direct_cidrs_file = {toml_str(str(rules_dir / "direct_cidrs.txt"))}',
        f'block_domains_file = {toml_str(str(rules_dir / "block_domains.txt"))}',
        f'block_quic_domains_file = {toml_str(str(rules_dir / "quic_block_domains.txt"))}',
        "block_udp_ports = [19302, 3478, 5349, 10000, 5350]",
    ]
    if sg_node:
        lines += [
            "",
            "[policy.domain_pin_files]",
            f'{toml_str(str(rules_dir / "meta_domains.txt"))} = {toml_str(sg_node)}',
            "",
            "[policy.cidr_pin_files]",
            f'{toml_str(str(rules_dir / "meta_cidrs.txt"))} = {toml_str(sg_node)}',
        ]
    lines += ["", "[proxy]"]
    for n in hy2_nodes:
        lines += [
            "",
            "[[proxy.hysteria2_nodes]]",
            f"name = {toml_str(n['name'])}",
            f"server = {toml_str(n['server'])}",
            f"port = {n['port']}",
            f"password = {toml_str(n['password'])}",
            f"insecure = {'true' if n['insecure'] else 'false'}",
        ]
        if n["sni"]:
            lines.append(f"sni = {toml_str(n['sni'])}")
        if n["obfs_password"]:
            lines.append(f"obfs_password = {toml_str(n['obfs_password'])}")
    for n in vless_nodes:
        lines += [
            "",
            "[[proxy.vless_reality_nodes]]",
            f"name = {toml_str(n['name'])}",
            f"server = {toml_str(n['server'])}",
            f"port = {n['port']}",
            f"uuid = {toml_str(n['uuid'])}",
            f"sni = {toml_str(n['sni'])}",
            f"pbk = {toml_str(n['pbk'])}",
            f"sid = {toml_str(n['sid'])}",
        ]
        if n["flow"]:
            lines.append(f"flow = {toml_str(n['flow'])}")
        if n["fp"]:
            lines.append(f"fp = {toml_str(n['fp'])}")

    toml_path = out_dir / "kite.toml"
    toml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(toml_path, 0o600)
    print(f"wrote {toml_path} (chmod 0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
