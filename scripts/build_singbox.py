import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "data" / "proxies.json"
OUTPUT_FILE = BASE_DIR / "dist" / "singbox_config.json"


def build_config(raw_proxies: list[dict]) -> dict:
    seen_tags = set()
    unique_proxies = []

    for item in raw_proxies:
        tag = item.get("tag")
        if not tag or tag in seen_tags:
            continue
        seen_tags.add(tag)
        unique_proxies.append(item)

    http_tags = [p["tag"] for p in unique_proxies if p.get("type") == "http"]
    server_tags = [
        p["tag"]
        for p in unique_proxies
        if p.get("type") in {"vmess", "vless", "shadowsocks", "trojan"}
    ]

    manual_list = ["@Freenetvt"] + http_tags + server_tags
    urltest_list = http_tags + server_tags

    outbounds = [
        {
            "type": "selector",
            "tag": "انتخابگر دستی",
            "outbounds": manual_list,
        },
        {
            "type": "selector",
            "tag": "@Freenetvm ورود",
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
        *unique_proxies,
        {
            "type": "direct",
            "tag": "direct",
        },
    ]

    return {
        "log": {
            "level": "info",
            "timestamp": True,
        },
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
    raw_proxies = json.loads(INPUT_FILE.read_text(encoding="utf-8"))
    config = build_config(raw_proxies)
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"Generated {OUTPUT_FILE} with {len(raw_proxies)} input proxies.")


if __name__ == "__main__":
    main()
