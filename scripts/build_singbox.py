import base64
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
PROXIES_JSON_PATH = DATA_DIR / "proxies.json"
OUTPUT_JSON_PATH = BASE_DIR / "dist" / "singbox_config.json"

IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
PORT_SUFFIX_RE = re.compile(r"[:\s|]+(\d{2,5})\s*$")
ANY_PORT_RE = re.compile(r"(?<!\d)(\d{2,5})(?!\d)")


def _b64_decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def _is_valid_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value.strip())
        return addr.version == 4
    except ValueError:
        return False


def _is_valid_port(value: int) -> bool:
    return 1 <= value <= 65535


def _extract_host_and_port(parts: list[str], raw_line: str) -> tuple[str | None, int | None, int | None]:
    if len(parts) >= 2:
        cand_host = parts[0].strip()
        try:
            cand_port = int(parts[1].strip())
        except ValueError:
            cand_port = None
        if cand_host and (_is_valid_ipv4(cand_host) or DOMAIN_RE.fullmatch(cand_host)) and cand_port and _is_valid_port(cand_port):
            return cand_host, cand_port, 1

    host_idx: int | None = None
    host_val: str | None = None

    for idx, part in enumerate(parts):
        m_ip = IPV4_RE.search(part)
        if m_ip and _is_valid_ipv4(m_ip.group(0)):
            host_idx = idx
            host_val = m_ip.group(0)
            break

    if host_val is None:
        for idx, part in enumerate(parts):
            m_dom = DOMAIN_RE.search(part)
            if m_dom:
                host_idx = idx
                host_val = m_dom.group(0)
                break

    if host_val is None:
        m_ip = IPV4_RE.search(raw_line)
        if m_ip and _is_valid_ipv4(m_ip.group(0)):
            host_val = m_ip.group(0)

    port_idx: int | None = None
    port_val: int | None = None

    for idx, part in enumerate(parts):
        if idx == host_idx:
            continue
        p_str = part.strip()
        if p_str.isdigit():
            p_num = int(p_str)
            if _is_valid_port(p_num):
                port_idx = idx
                port_val = p_num
                break

    if port_val is None:
        for idx, part in enumerate(parts):
            m_suf = PORT_SUFFIX_RE.search(part)
            if m_suf:
                p_num = int(m_suf.group(1))
                if _is_valid_port(p_num):
                    port_idx = idx
                    port_val = p_num
                    break

    if port_val is None:
        for idx, part in enumerate(parts):
            if idx == host_idx:
                continue
            for m_p in ANY_PORT_RE.finditer(part):
                p_num = int(m_p.group(1))
                if _is_valid_port(p_num):
                    port_idx = idx
                    port_val = p_num
                    break
            if port_val is not None:
                break

    return host_val, port_val, port_idx


def parse_ss_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("ss://"):
        return None
    body = raw[5:]
    tag = fallback_tag
    if "#" in body:
        body, frag = body.split("#", 1)
        if unquote(frag).strip():
            tag = unquote(frag).strip()

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:
            try:
                userinfo = _b64_decode(userinfo)
            except Exception:
                return None
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        hostport = hostport.split("?", 1)[0]
        if ":" not in hostport:
            return None
        server, port_str = hostport.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return None
        if not server or not _is_valid_port(port):
            return None
        return {
            "type": "shadowsocks",
            "tag": tag,
            "server": server.strip("[]"),
            "server_port": port,
            "method": unquote(method).strip(),
            "password": unquote(password).strip(),
        }

    try:
        decoded = _b64_decode(body)
        if "@" in decoded and ":" in decoded:
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
            server, port_str = hostport.rsplit(":", 1)
            port = int(port_str)
            if server and _is_valid_port(port):
                return {
                    "type": "shadowsocks",
                    "tag": tag,
                    "server": server.strip("[]"),
                    "server_port": port,
                    "method": method.strip(),
                    "password": password.strip(),
                }
    except Exception:
        return None
    return None


def parse_trojan_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("trojan://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    sni = (qs.get("sni") or qs.get("peer") or [parsed.hostname])[0]
    out: dict = {
        "type": "trojan",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "password": unquote(parsed.username or ""),
        "tls": {
            "enabled": True,
            "server_name": sni,
            "insecure": True,
        },
    }
    net_type = (qs.get("type") or [""])[0].lower()
    if net_type == "ws":
        out["transport"] = {
            "type": "ws",
            "path": (qs.get("path") or ["/"])[0],
        }
    return out


def parse_vless_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("vless://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    security = (qs.get("security") or ["none"])[0].lower()
    out: dict = {
        "type": "vless",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": unquote(parsed.username or ""),
    }
    flow = (qs.get("flow") or [""])[0]
    if flow:
        out["flow"] = flow
    if security in ("tls", "reality"):
        sni = (qs.get("sni") or [parsed.hostname])[0]
        tls_cfg: dict = {"enabled": True, "server_name": sni}
        if security == "reality":
            pbk = (qs.get("pbk") or [""])[0]
            sid = (qs.get("sid") or [""])[0]
            fp = (qs.get("fp") or ["chrome"])[0]
            tls_cfg["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        out["tls"] = tls_cfg
    net_type = (qs.get("type") or [""])[0].lower()
    if net_type == "ws":
        out["transport"] = {
            "type": "ws",
            "path": (qs.get("path") or ["/"])[0],
        }
    return out


def parse_vmess_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("vmess://"):
        return None
    try:
        payload = json.loads(_b64_decode(raw[8:]))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    server = str(payload.get("add") or "").strip()
    try:
        port = int(payload.get("port") or 0)
    except (ValueError, TypeError):
        return None
    if not server or not _is_valid_port(port):
        return None
    tag = str(payload.get("ps") or "").strip() or fallback_tag
    security = str(payload.get("scy") or "auto").strip() or "auto"
    out: dict = {
        "type": "vmess",
        "tag": tag,
        "server": server,
        "server_port": port,
        "uuid": str(payload.get("id") or "").strip(),
        "security": security,
    }
    if str(payload.get("tls") or "").lower() in ("tls", "1", "true"):
        out["tls"] = {
            "enabled": True,
            "server_name": str(payload.get("sni") or payload.get("host") or server).strip(),
            "insecure": True,
        }
    if str(payload.get("net") or "").lower() == "ws":
        out["transport"] = {
            "type": "ws",
            "path": str(payload.get("path") or "/").strip() or "/",
        }
    return out


def parse_http_line(line: str, fallback_tag: str) -> dict | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    def attach_auth(outbound: dict, user: str, pwd: str) -> dict:
        clean_user = unquote(user).strip() if user else ""
        clean_pwd = unquote(pwd).strip() if pwd else ""
        if clean_user:
            outbound["username"] = clean_user
        if clean_pwd:
            outbound["password"] = clean_pwd
        return outbound

    if "|" in line:
        parts = [p.strip() for p in line.split("|") if p.strip()]
        if len(parts) < 2:
            return None

        server, port, port_idx = _extract_host_and_port(parts, line)
        if not server or not port or not _is_valid_port(port):
            return None

        remaining = [
            p for i, p in enumerate(parts)
            if p != server and i != port_idx
        ]

        tag = fallback_tag
        auth_candidates: list[str] = []

        for item in remaining:
            has_non_ascii = any(ord(ch) > 127 for ch in item)
            if has_non_ascii or "@" in item or " " in item:
                if tag == fallback_tag:
                    tag = unquote(item).strip()
                else:
                    auth_candidates.append(item)
            else:
                auth_candidates.append(item)

        username = auth_candidates[0] if len(auth_candidates) >= 1 else ""
        password = auth_candidates[1] if len(auth_candidates) >= 2 else ""

        outbound: dict = {
            "type": "http",
            "tag": tag or fallback_tag,
            "server": server,
            "server_port": port,
        }
        return attach_auth(outbound, username, password)

    if line.startswith(("http://", "https://")):
        parsed = urlparse(line)
        if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
            return None
        tag = unquote(parsed.fragment).strip() or fallback_tag
        outbound = {
            "type": "http",
            "tag": tag,
            "server": parsed.hostname,
            "server_port": int(parsed.port),
        }
        return attach_auth(outbound, parsed.username or "", parsed.password or "")

    tag = fallback_tag
    core = line
    if "#" in core:
        core, frag = core.split("#", 1)
        core = core.strip()
        if frag.strip():
            tag = unquote(frag.strip())

    parts = core.split(":")
    if len(parts) < 2:
        return None
    server = parts[0].strip()
    try:
        port = int(parts[1].strip())
    except ValueError:
        return None
    if not server or not port or not _is_valid_port(port):
        return None

    outbound = {
        "type": "http",
        "tag": tag,
        "server": server,
        "server_port": port,
    }
    username = parts[2] if len(parts) >= 3 else ""
    password = parts[3] if len(parts) >= 4 else ""
    return attach_auth(outbound, username, password)


def parse_any_line(line: str, fallback_tag: str) -> dict | None:
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if s.startswith("ss://"):
        return parse_ss_link(s, fallback_tag)
    if s.startswith("trojan://"):
        return parse_trojan_link(s, fallback_tag)
    if s.startswith("vless://"):
        return parse_vless_link(s, fallback_tag)
    if s.startswith("vmess://"):
        return parse_vmess_link(s, fallback_tag)
    return parse_http_line(s, fallback_tag)


def load_json_proxies(path: Path) -> list[dict]:
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        for key in ("outbounds", "proxies", "items", "data"):
            if isinstance(data.get(key), list):
                return [item for item in data[key] if isinstance(item, dict)]
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def load_text_proxies_from_data_dir(data_dir: Path) -> list[dict]:
    if not data_dir.exists():
        return []
    proxies: list[dict] = []
    for txt_path in sorted(data_dir.glob("*.txt")):
        lines = txt_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            parsed = parse_any_line(line, f"{txt_path.stem}-{idx}")
            if parsed:
                proxies.append(parsed)
    return proxies


def ensure_unique_tags(proxies: list[dict]) -> list[dict]:
    seen_tags: set[str] = set()
    reserved = {"PROXY", "GLOBAL", "AUTO", "DIRECT", "BLOCK"}
    unique_proxies: list[dict] = []

    for idx, item in enumerate(proxies, start=1):
        outbound = dict(item)
        base_tag = str(outbound.get("tag") or f"Node-{idx}").strip()
        if not base_tag or base_tag in reserved:
            base_tag = f"Node-{idx}"

        tag = base_tag
        counter = 2
        while tag in seen_tags:
            tag = f"{base_tag} ({counter})"
            counter += 1

        seen_tags.add(tag)
        outbound["tag"] = tag
        unique_proxies.append(outbound)

    return unique_proxies


def build_config(proxies: list[dict]) -> dict:
    proxy_tags = [p["tag"] for p in proxies]
    selector_members = (["AUTO"] + proxy_tags + ["DIRECT"]) if proxy_tags else ["DIRECT"]
    global_members = (["PROXY", "AUTO"] + proxy_tags + ["DIRECT"]) if proxy_tags else ["DIRECT"]
    urltest_members = proxy_tags if proxy_tags else ["DIRECT"]

    inbounds: list[dict] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126",
            ],
            "auto_route": True,
            "strict_route": True,
            "stack": "mixed",
            "platform": {
                "http_proxy": {
                    "server": "127.0.0.1",
                    "server_port": 20219,
                }
            },
        },
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 20219,
            "udp_fragment": False,
        },
        {
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": 20220,
            "udp_fragment": False,
        },
        {
            "type": "http",
            "tag": "http-in",
            "listen": "127.0.0.1",
            "listen_port": 20221,
        },
    ]

    outbounds: list[dict] = [
        {
            "type": "selector",
            "tag": "PROXY",
            "outbounds": selector_members,
            "default": "AUTO" if proxy_tags else "DIRECT",
        },
        {
            "type": "selector",
            "tag": "GLOBAL",
            "outbounds": global_members,
            "default": "PROXY" if proxy_tags else "DIRECT",
        },
        {
            "type": "urltest",
            "tag": "AUTO",
            "outbounds": urltest_members,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "10m",
            "tolerance": 50,
        },
        *proxies,
        {
            "type": "direct",
            "tag": "DIRECT",
        },
        {
            "type": "block",
            "tag": "BLOCK",
        },
    ]

    return {
        "log": {
            "level": "info",
        },
        "dns": {
            "servers": [
                {
                    "tag": "remote-dns",
                    "type": "https",
                    "server": "8.8.8.8",
                    "server_port": 443,
                    "detour": "PROXY",
                },
                {
                    "tag": "local-dns",
                    "type": "udp",
                    "server": "223.5.5.5",
                    "server_port": 53,
                },
            ],
            "final": "remote-dns",
            "strategy": "prefer_ipv4",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": "local-dns",
            "rules": [
                {
                    "action": "sniff",
                },
                {
                    "protocol": "dns",
                    "action": "hijack-dns",
                },
                {
                    "ip_is_private": True,
                    "outbound": "DIRECT",
                },
                {
                    "domain_suffix": [".ir"],
                    "outbound": "DIRECT",
                },
            ],
            "final": "GLOBAL",
            "auto_detect_interface": True,
        },
    }


def main() -> None:
    json_proxies = load_json_proxies(PROXIES_JSON_PATH)
    txt_proxies = load_text_proxies_from_data_dir(DATA_DIR)
    combined = ensure_unique_tags(json_proxies + txt_proxies)

    config = build_config(combined)
    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"Loaded {len(json_proxies)} from proxies.json and "
        f"{len(txt_proxies)} from data/*.txt -> "
        f"Total {len(combined)} proxies written to {OUTPUT_JSON_PATH}"
    )


if __name__ == "__main__":
    main()
