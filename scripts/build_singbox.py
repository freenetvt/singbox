import base64
import json
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "data" / "links.txt"
OUTPUT_FILE = BASE_DIR / "config" / "singbox" / "singbox_config.json"


def b64_decode_pad(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def parse_vless(uri: str, fallback_tag: str) -> dict | None:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port or not parsed.username:
        return None

    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    get_q = lambda k, d="": qs.get(k, [d])[0]

    outbound: dict = {
        "type": "vless",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": unquote(parsed.username),
    }

    flow = get_q("flow")
    if flow:
        outbound["flow"] = flow

    security = get_q("security")
    sni = get_q("sni") or get_q("host")
    fp = get_q("fp", "chrome")
    pbk = get_q("pbk")
    sid = get_q("sid")

    if security in {"tls", "reality"} or pbk:
        tls_obj: dict = {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp},
        }
        if pbk or security == "reality":
            reality_obj: dict = {"enabled": True, "public_key": pbk}
            if sid:
                reality_obj["short_id"] = sid
            tls_obj["reality"] = reality_obj
        outbound["tls"] = tls_obj

    net = get_q("type") or get_q("net")
    path = get_q("path", "/")
    host = get_q("host") or sni

    if net == "ws":
        tr: dict = {"type": "ws", "path": path or "/"}
        if host:
            tr["headers"] = {"Host": host}
        outbound["transport"] = tr
    elif net in {"http", "h2"}:
        tr = {"type": "http"}
        if path:
            tr["path"] = path
        if host:
            tr["host"] = [host]
        outbound["transport"] = tr

    return outbound


def parse_vmess(uri: str, fallback_tag: str) -> dict | None:
    raw_b64 = uri[len("vmess://") :].split("#", 1)[0].strip()
    frag = unquote(uri.split("#", 1)[1]).strip() if "#" in uri else ""

    try:
        data = json.loads(b64_decode_pad(raw_b64))
    except Exception:
        return None

    host = str(data.get("add", "")).strip()
    port = int(data.get("port", 0) or 0)
    uuid = str(data.get("id", "")).strip()
    if not host or not port or not uuid:
        return None

    tag = frag or str(data.get("ps", "")).strip() or fallback_tag
    outbound: dict = {
        "type": "vmess",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": str(data.get("scy") or "auto"),
    }

    sni = str(data.get("sni") or "").strip()
    if str(data.get("tls", "")).strip() in {"tls", "1", "true", "True"} or sni:
        tls_obj: dict = {"enabled": True}
        if sni:
            tls_obj["server_name"] = sni
        outbound["tls"] = tls_obj

    net = str(data.get("net") or "").strip()
    path = str(data.get("path") or "/").strip() or "/"
    v_host = str(data.get("host") or sni or "").strip()

    if net == "ws":
        tr: dict = {"type": "ws", "path": path}
        if v_host:
            tr["headers"] = {"Host": v_host}
        outbound["transport"] = tr
    elif net in {"h2", "http"}:
        tr = {"type": "http"}
        if path:
            tr["path"] = path
        if v_host:
            tr["host"] = [v_host]
        outbound["transport"] = tr

    return outbound


def parse_ss(uri: str, fallback_tag: str) -> dict | None:
    main_part, _, frag_part = uri[len("ss://") :].partition("#")
    tag = unquote(frag_part).strip() or fallback_tag
    main_part = main_part.split("?", 1)[0].strip()

    if "@" in main_part:
        userinfo, hostport = main_part.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = b64_decode_pad(userinfo)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
    else:
        decoded = b64_decode_pad(main_part)
        if "@" not in decoded:
            return None
        creds, hostport = decoded.rsplit("@", 1)
        if ":" not in creds:
            return None
        method, password = creds.split(":", 1)

    if hostport.startswith("["):
        host, rest = hostport[1:].split("]:", 1)
    else:
        host, rest = hostport.rsplit(":", 1)

    port = int(rest)
    if not host or not port or not method or not password:
        return None

    return {
        "type": "shadowsocks",
        "tag": tag,
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }


def parse_links(text: str) -> list[dict]:
    proxies: list[dict] = []
    seen_tags: set[str] = set()
    counter = 1

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        fallback_tag = f"🌐@𝙁𝙍𝙀𝙀𝙉𝙀𝙏𝙑𝙏-{counter}"
        outbound = None

        if line.startswith("vless://"):
            outbound = parse_vless(line, fallback_tag)
        elif line.startswith("vmess://"):
            outbound = parse_vmess(line, fallback_tag)
        elif line.startswith("ss://"):
            outbound = parse_ss(line, fallback_tag)

        if not outbound:
            continue

        base_tag = outbound["tag"]
        final_tag = base_tag
        suffix = 2
        while final_tag in seen_tags:
            final_tag = f"{base_tag} ({suffix})"
            suffix += 1

        outbound["tag"] = final_tag
        seen_tags.add(final_tag)
        proxies.append(outbound)
        counter += 1

    return proxies


def build_config(proxies: list[dict]) -> dict:
    server_tags = [p["tag"] for p in proxies]
    manual_list = ["@Freenetvt"] + server_tags
    urltest_list = server_tags

    outbounds = [
        {
            "type": "selector",
            "tag": "انتخابگر دستی",
            "outbounds": manual_list,
        },
        {
            "type": "selector",
            "tag": "@Freenetvm ورود ",
            "outbounds": ["@Freenetvt"],
        },
        {
            "type": "selector",
            "tag": "@𝐅𝐫𝐞𝐞𝐧𝐞𝐭𝐯𝐭 کانال تلگرام",
            "outbounds": ["@Freenetvt"],
        },
        {
            "type": "urltest",
            "tag": "@Freenetvt",
            "outbounds": urltest_list,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m0s",
            "tolerance": 200,
        },
        *proxies,
        {
            "type": "direct",
            "tag": "direct",
        },
    ]

    return {
        "log": {"level": "info", "timestamp": True},
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "external_ui": "ui",
                "secret": "",
                "external_ui_download_url": "https://gh-proxy.com/https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
                "external_ui_download_detour": "direct",
                "default_mode": "rule",
            },
            "cache_file": {
                "enabled": True,
                "store_fakeip": True,
                "store_dns": True,
            },
        },
        "dns": {
            "servers": [
                {"tag": "local", "type": "local"},
                {
                    "tag": "hosts",
                    "type": "hosts",
                    "predefined": {
                        "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
                        "dns.google": ["8.8.8.8", "8.8.4.4"],
                    },
                },
                {
                    "tag": "alidns",
                    "type": "https",
                    "server": "dns.alidns.com",
                    "domain_resolver": "hosts",
                },
                {
                    "tag": "ggdns",
                    "type": "https",
                    "server": "dns.google",
                    "domain_resolver": "hosts",
                    "detour": "@Freenetvt",
                },
                {
                    "tag": "fakeip",
                    "type": "fakeip",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18",
                },
            ],
            "rules": [
                {"clash_mode": "direct", "server": "local"},
                {"clash_mode": "global", "server": "ggdns"},
                {"query_type": ["A", "AAAA"], "server": "fakeip"},
                {"action": "evaluate", "server": "alidns"},
            ],
            "final": "ggdns",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {
                "tag": "tun-in",
                "type": "tun",
                "address": ["172.19.0.0/30", "fdfe:dcba:9876::0/126"],
                "stack": "system",
                "auto_route": True,
                "strict_route": True,
                "platform": {
                    "http_proxy": {
                        "enabled": True,
                        "server": "127.0.0.1",
                        "server_port": 7890,
                    }
                },
            },
            {
                "tag": "mixed-in",
                "type": "mixed",
                "listen": "127.0.0.1",
                "listen_port": 7890,
            },
        ],
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": "hosts",
            "rules": [
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "انتخابگر دستی",
            "auto_detect_interface": True,
        },
    }


def main():
    text = INPUT_FILE.read_text(encoding="utf-8")
    proxies = parse_links(text)
    config = build_config(proxies)
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"Converted {len(proxies)} links -> {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
