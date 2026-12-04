import base64
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
PROXIES_JSON_PATH = DATA_DIR / "proxies.json"
STRUCTURE_JSON_PATH = BASE_DIR / "structure.json"
OUTPUT_JSON_PATH = BASE_DIR / "dist" / "singbox_config.json"

MANUAL_SELECTOR_TAG = "انتخابگر دستی"
GROUP_ENTRY_TAG = "@Freenetvm ورود "
GROUP_CHANNEL_TAG = "@𝐅𝐫𝐞𝐞𝐧𝐞𝐭𝐯𝐭 کانال تلگرام"
URLTEST_TAG = "@Freenetvt"

URLTEST_URL = "https://www.gstatic.com/generate_204"
URLTEST_INTERVAL = "3m0s"
URLTEST_TOLERANCE = 200

IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
PORT_SUFFIX_RE = re.compile(r"[:\s|]+(\d{2,5})\s*$")
ANY_PORT_RE = re.compile(r"(?<!\d)(\d{2,5})(?!\d)")

TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096}

SS_ALLOWED_METHODS = {
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-256-gcm",
    "aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-chacha20-poly1305",
}


def _b64_decode(s: str) -> str:
    s = "".join(s.strip().split()).replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def _expand_b64_if_needed(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    schemes = ("://", "vmess://", "vless://", "trojan://", "ss://", "tuic://", "hysteria2://", "hy2://")
    if any(k in stripped for k in schemes):
        return stripped
    compact = "".join(stripped.split())
    if len(compact) >= 24 and all(c.isalnum() or c in "+/=-_" for c in compact):
        try:
            decoded = _b64_decode(compact)
            if any(k in decoded for k in schemes):
                return decoded
        except Exception:
            pass
    return stripped


def _is_valid_port(value: int) -> bool:
    return 1 <= value <= 65535


def _looks_like_host(value: str) -> bool:
    v = value.strip().strip("[]")
    if not v or " " in v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(DOMAIN_RE.fullmatch(v))


def _extract_host_and_port(parts: list[str], raw_line: str) -> tuple[str | None, int | None, int | None]:
    if len(parts) >= 2:
        cand_host = parts[0].strip().strip("[]")
        try:
            cand_port = int(parts[1].strip())
        except ValueError:
            cand_port = None
        if _looks_like_host(cand_host) and cand_port and _is_valid_port(cand_port):
            return cand_host, cand_port, 1

    host_idx: int | None = None
    host_val: str | None = None

    for idx, part in enumerate(parts):
        m_ip = IPV4_RE.search(part)
        if m_ip and _looks_like_host(m_ip.group(0)):
            host_idx = idx
            host_val = m_ip.group(0)
            break

    if host_val is None:
        for idx, part in enumerate(parts):
            m_dom = DOMAIN_RE.search(part)
            if m_dom and _looks_like_host(m_dom.group(0)):
                host_idx = idx
                host_val = m_dom.group(0)
                break

    if host_val is None:
        m_ip = IPV4_RE.search(raw_line)
        if m_ip and _looks_like_host(m_ip.group(0)):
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


def _build_tls_from_qs(
    qs: dict[str, list[str]],
    default_sni: str,
    port: int = 0,
    force_tls: bool = False,
    force_reality: bool = False,
) -> dict | None:
    security = (qs.get("security") or [""])[0].strip().lower()
    raw_sni = (qs.get("sni") or qs.get("peer") or [""])[0].strip()
    sni = raw_sni or default_sni
    alpn_raw = (qs.get("alpn") or [""])[0].strip()
    alpn = [x.strip() for x in alpn_raw.split(",") if x.strip()] if alpn_raw else []
    fp = (qs.get("fp") or ["chrome"])[0].strip() or "chrome"

    if security == "none" and not force_reality:
        return None

    if force_reality or security == "reality":
        pbk = (qs.get("pbk") or [""])[0].strip()
        if not pbk:
            return None
        sid = (qs.get("sid") or [""])[0].strip()
        tls_cfg: dict = {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp},
            "reality": {"enabled": True, "public_key": pbk, "short_id": sid},
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        return tls_cfg

    should_enable_tls = force_tls or security == "tls" or (security == "" and port in TLS_PORTS)
    if should_enable_tls:
        tls_cfg = {
            "enabled": True,
            "server_name": sni,
            "insecure": True,
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        if "fp" in qs or port in TLS_PORTS:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        return tls_cfg

    return None


def _build_transport_from_qs(qs: dict[str, list[str]], net_type: str, default_host: str) -> dict | None:
    net = net_type.lower()
    if net == "ws":
        host = (qs.get("host") or [default_host])[0].strip()
        path = (qs.get("path") or ["/"])[0].strip() or "/"
        tr: dict = {"type": "ws", "path": path}
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if net == "grpc":
        service_name = (qs.get("serviceName") or qs.get("path") or [""])[0].strip()
        tr = {"type": "grpc"}
        if service_name:
            tr["service_name"] = service_name
        return tr
    if net == "http":
        host = (qs.get("host") or [default_host])[0].strip()
        path = (qs.get("path") or ["/"])[0].strip() or "/"
        tr = {"type": "http", "path": path}
        if host:
            tr["host"] = [h.strip() for h in host.split(",") if h.strip()]
        return tr
    if net == "httpupgrade":
        host = (qs.get("host") or [default_host])[0].strip()
        path = (qs.get("path") or ["/"])[0].strip() or "/"
        tr = {"type": "httpupgrade", "path": path}
        if host:
            tr["host"] = host
        return tr
    return None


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

    body = body.split("?", 1)[0].rstrip("/")
    server = ""
    port = 0
    method = ""
    password = ""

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
        if ":" not in hostport:
            return None
        server, port_str = hostport.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return None
    else:
        try:
            decoded = _b64_decode(body)
            if "@" in decoded and ":" in decoded:
                userinfo, hostport = decoded.rsplit("@", 1)
                method, password = userinfo.split(":", 1)
                server, port_str = hostport.rsplit(":", 1)
                port = int(port_str)
        except Exception:
            return None

    method = unquote(method).strip()
    password = unquote(password).strip()
    server = server.strip().strip("[]")
    if method not in SS_ALLOWED_METHODS or not server or not _is_valid_port(port):
        return None

    return {
        "type": "shadowsocks",
        "tag": tag,
        "server": server,
        "server_port": port,
        "method": method,
        "password": password,
        "udp_over_tcp": True,
    }


def parse_trojan_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("trojan://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    port = int(parsed.port)
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "trojan",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": port,
        "password": unquote(parsed.username or ""),
    }
    tls = _build_tls_from_qs(qs, parsed.hostname, port=port, force_tls=True)
    if tls:
        out["tls"] = tls
    net_type = (qs.get("type") or [""])[0].lower()
    if net_type in ("ws", "grpc", "http", "httpupgrade"):
        tr = _build_transport_from_qs(qs, net_type, parsed.hostname)
        if tr:
            out["transport"] = tr
    return out


def parse_vless_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("vless://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    port = int(parsed.port)
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    security = (qs.get("security") or [""])[0].strip().lower()
    is_reality = security == "reality"

    out: dict = {
        "type": "vless",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": port,
        "uuid": unquote(parsed.username or ""),
        "packet_encoding": "xudp",
    }
    flow = (qs.get("flow") or [""])[0].strip()
    if flow:
        out["flow"] = flow

    tls = _build_tls_from_qs(qs, parsed.hostname, port=port, force_reality=is_reality)
    if is_reality and not tls:
        return None
    if tls:
        out["tls"] = tls

    net_type = (qs.get("type") or [""])[0].lower()
    if net_type in ("ws", "grpc", "http", "httpupgrade"):
        tr = _build_transport_from_qs(qs, net_type, parsed.hostname)
        if tr:
            out["transport"] = tr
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
        aid = int(payload.get("aid") or 0)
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
    if aid:
        out["alter_id"] = aid
    tls_flag = str(payload.get("tls") or "").strip().lower()
    if tls_flag in ("tls", "1", "true") or (tls_flag == "" and port in TLS_PORTS):
        sni = str(payload.get("sni") or payload.get("host") or server).strip()
        if sni:
            out["tls"] = {
                "enabled": True,
                "server_name": sni,
            }
    net = str(payload.get("net") or "").lower()
    if net in ("ws", "grpc", "http", "httpupgrade"):
        host = str(payload.get("host") or server).strip()
        path = str(payload.get("path") or "/").strip() or "/"
        if net == "ws":
            tr: dict = {"type": "ws", "path": path}
            if host:
                tr["headers"] = {"Host": host}
            out["transport"] = tr
        elif net == "grpc":
            out["transport"] = {"type": "grpc", "service_name": path.lstrip("/")}
        elif net == "http":
            tr = {"type": "http", "path": path}
            if host:
                tr["host"] = [host]
            out["transport"] = tr
        elif net == "httpupgrade":
            tr = {"type": "httpupgrade", "path": path}
            if host:
                tr["host"] = host
            out["transport"] = tr
    return out


def parse_tuic_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("tuic://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    port = int(parsed.port)
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "tuic",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": port,
        "uuid": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "congestion_control": (qs.get("congestion_control") or ["bbr"])[0].strip() or "bbr",
        "udp_relay_mode": (qs.get("udp_relay_mode") or ["native"])[0].strip() or "native",
        "zero_rtt_handshake": False,
        "heartbeat": "10s",
        "network": "tcp",
    }
    tls = _build_tls_from_qs(qs, parsed.hostname, port=port, force_tls=True)
    if tls:
        out["tls"] = tls
    return out


def parse_hy2_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith(("hysteria2://", "hy2://")):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    port = int(parsed.port)
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "hysteria2",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": port,
        "password": unquote(parsed.username or ""),
        "hop_interval": "10s",
    }
    if qs.get("mport"):
        out["server_ports"] = [qs["mport"][0].strip()]
    obfs_type = (qs.get("obfs") or [""])[0].strip()
    if obfs_type:
        out["obfs"] = {
            "type": obfs_type,
            "password": (qs.get("obfs-password") or [""])[0].strip(),
        }
    tls = _build_tls_from_qs(qs, parsed.hostname, port=port, force_tls=True)
    if tls:
        out["tls"] = tls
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

    if line.startswith(("http://", "https://")):
        parsed = urlparse(line)
        if not parsed.hostname or not _looks_like_host(parsed.hostname) or not parsed.port or not _is_valid_port(int(parsed.port)):
            return None
        tag = unquote(parsed.fragment).strip() or fallback_tag
        outbound: dict = {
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

    if "|" in core:
        parts = [p.strip() for p in core.split("|") if p.strip()]
        server, port, port_idx = _extract_host_and_port(parts, core)
        if not server or not port or not _is_valid_port(port):
            return None

        remaining = [p for i, p in enumerate(parts) if p != server and i != port_idx]
        auth_candidates: list[str] = []
        for item in remaining:
            has_non_ascii = any(ord(ch) > 127 for ch in item)
            if has_non_ascii or " " in item:
                if tag == fallback_tag:
                    tag = unquote(item).strip()
                else:
                    auth_candidates.append(item)
            else:
                auth_candidates.append(item)

        username = auth_candidates[0] if len(auth_candidates) >= 1 else ""
        password = auth_candidates[1] if len(auth_candidates) >= 2 else ""

        outbound = {
            "type": "http",
            "tag": tag or fallback_tag,
            "server": server,
            "server_port": port,
        }
        return attach_auth(outbound, username, password)

    parts = core.split(":")
    if len(parts) < 2:
        return None
    server = parts[0].strip().strip("[]")
    if not _looks_like_host(server):
        return None
    try:
        port = int(parts[1].strip())
    except ValueError:
        return None
    if not _is_valid_port(port):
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
    if s.startswith("tuic://"):
        return parse_tuic_link(s, fallback_tag)
    if s.startswith(("hysteria2://", "hy2://")):
        return parse_hy2_link(s, fallback_tag)
    return parse_http_line(s, fallback_tag)


def _extract_outbound_dicts(obj: object) -> list[dict]:
    found: list[dict] = []
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and ("server" in item or "type" in item):
                found.append(item)
            else:
                found.extend(_extract_outbound_dicts(item))
    elif isinstance(obj, dict):
        if "server" in obj and "type" in obj:
            found.append(obj)
        else:
            for key in ("outbounds", "proxies", "items", "data", "nodes", "servers"):
                if key in obj:
                    found.extend(_extract_outbound_dicts(obj[key]))
    return found


def load_json_proxies(path: Path) -> list[dict]:
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []
    return _extract_outbound_dicts(data)


def load_text_proxies_from_data_dir(data_dir: Path) -> tuple[list[dict], int, int]:
    if not data_dir.exists():
        return [], 0, 0
    proxies: list[dict] = []
    http_count = 0
    links_count = 0

    for txt_path in sorted(data_dir.glob("*.txt")):
        content = _expand_b64_if_needed(txt_path.read_text(encoding="utf-8"))
        for idx, line in enumerate(content.splitlines(), start=1):
            parsed = parse_any_line(line, f"🌐@𝙁𝙍𝙀𝙀𝙉𝙀𝙏𝙑𝙏-{idx}")
            if parsed:
                proxies.append(parsed)
                if txt_path.name == "http_proxies.txt" or parsed.get("type") == "http":
                    http_count += 1
                else:
                    links_count += 1

    return proxies, http_count, links_count


def ensure_unique_tags(proxies: list[dict]) -> list[dict]:
    seen_tags: set[str] = set()
    reserved = {
        MANUAL_SELECTOR_TAG,
        GROUP_ENTRY_TAG,
        GROUP_CHANNEL_TAG,
        URLTEST_TAG,
        "direct",
        "DIRECT",
        "BLOCK",
    }
    unique_proxies: list[dict] = []

    for idx, item in enumerate(proxies, start=1):
        outbound = dict(item)
        base_tag = str(outbound.get("tag") or f"🌐@𝙁𝙍𝙀𝙀𝙉𝙀𝙏𝙑𝙏-{idx}").strip()
        if not base_tag or base_tag in reserved:
            base_tag = f"🌐@𝙁𝙍𝙀𝙀𝙉𝙀𝙏𝙑𝙏-{idx}"

        tag = base_tag
        counter = 2
        while tag in seen_tags:
            tag = f"{base_tag} ({counter})"
            counter += 1

        seen_tags.add(tag)
        outbound["tag"] = tag
        unique_proxies.append(outbound)

    return unique_proxies


def default_structure() -> dict:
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
                {
                    "tag": "local",
                    "type": "local",
                },
                {
                    "tag": "hosts",
                    "type": "hosts",
                    "predefined": {
                        "dns.alidns.com": [
                            "223.5.5.5",
                            "223.6.6.6",
                        ],
                        "dns.google": [
                            "8.8.8.8",
                            "8.8.4.4",
                        ],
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
                    "detour": URLTEST_TAG,
                },
                {
                    "tag": "fakeip",
                    "type": "fakeip",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18",
                },
            ],
            "rules": [
                {
                    "clash_mode": "direct",
                    "server": "local",
                },
                {
                    "clash_mode": "global",
                    "server": "ggdns",
                },
                {
                    "query_type": [
                        "A",
                        "AAAA",
                    ],
                    "server": "fakeip",
                },
                {
                    "action": "evaluate",
                    "server": "alidns",
                },
            ],
            "final": "ggdns",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {
                "tag": "tun-in",
                "type": "tun",
                "address": [
                    "172.19.0.0/30",
                    "fdfe:dcba:9876::0/126",
                ],
                "stack": "system",
                "auto_route": True,
                "strict_route": True,
                "platform": {
                    "http_proxy": {
                        "enabled": true,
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
        "outbounds": [],
        "route": {
            "default_domain_resolver": "hosts",
            "rules": [
                {
                    "protocol": "dns",
                    "action": "hijack-dns",
                },
                {
                    "ip_is_private": True,
                    "outbound": "direct",
                },
            ],
            "final": MANUAL_SELECTOR_TAG,
            "auto_detect_interface": True,
        },
    }


def build_config(proxies: list[dict]) -> dict:
    if STRUCTURE_JSON_PATH.exists():
        structure = json.loads(STRUCTURE_JSON_PATH.read_text(encoding="utf-8"))
    else:
        structure = default_structure()

    proxy_tags = [p["tag"] for p in proxies]
    urltest_targets = proxy_tags if proxy_tags else ["direct"]

    manual_selector = {
        "type": "selector",
        "tag": MANUAL_SELECTOR_TAG,
        "outbounds": list(dict.fromkeys([URLTEST_TAG, *urltest_targets])),
    }

    entry_selector = {
        "type": "selector",
        "tag": GROUP_ENTRY_TAG,
        "outbounds": [URLTEST_TAG],
    }

    channel_selector = {
        "type": "selector",
        "tag": GROUP_CHANNEL_TAG,
        "outbounds": [URLTEST_TAG],
    }

    auto_urltest = {
        "type": "urltest",
        "tag": URLTEST_TAG,
        "outbounds": urltest_targets,
        "url": URLTEST_URL,
        "interval": URLTEST_INTERVAL,
        "tolerance": URLTEST_TOLERANCE,
    }

    direct_outbound = {"type": "direct", "tag": "direct"}

    structure["outbounds"] = [
        manual_selector,
        entry_selector,
        channel_selector,
        auto_urltest,
        *proxies,
        direct_outbound,
    ]
    return structure


def main() -> None:
    json_proxies = load_json_proxies(PROXIES_JSON_PATH)
    txt_proxies, http_count, links_count = load_text_proxies_from_data_dir(DATA_DIR)
    combined = ensure_unique_tags(json_proxies + txt_proxies)

    config = build_config(combined)
    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"http_proxies.txt/http: {http_count} | links/txt: {links_count} | "
        f"proxies.json: {len(json_proxies)} -> Total {len(combined)} proxies written to {OUTPUT_JSON_PATH}"
    )


if __name__ == "__main__":
    main()
