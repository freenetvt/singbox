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

IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
PORT_SUFFIX_RE = re.compile(r"[:\s|]+(\d{2,5})\s*$")
ANY_PORT_RE = re.compile(r"(?<!\d)(\d{2,5})(?!\d)")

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
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def _is_valid_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value.strip()).version == 4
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


def _build_tls_from_qs(qs: dict[str, list[str]], default_sni: str, force_reality: bool = False) -> dict | None:
    security = (qs.get("security") or ["none"])[0].lower()
    sni = (qs.get("sni") or qs.get("peer") or [default_sni])[0].strip()
    alpn_raw = (qs.get("alpn") or [""])[0].strip()
    alpn = [x.strip() for x in alpn_raw.split(",") if x.strip()] if alpn_raw else []
    fp = (qs.get("fp") or ["chrome"])[0].strip() or "chrome"

    if force_reality or security == "reality":
        pbk = (qs.get("pbk") or [""])[0].strip()
        if not pbk:
            return None
        sid = (qs.get("sid") or [""])[0].strip()
        tls_cfg: dict = {
            "enabled": True,
            "server_name": sni or default_sni,
            "utls": {"enabled": True, "fingerprint": fp},
            "reality": {"enabled": True, "public_key": pbk, "short_id": sid},
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        return tls_cfg

    if security == "tls" or sni:
        tls_cfg = {
            "enabled": True,
            "server_name": sni or default_sni,
            "insecure": True,
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        if "fp" in qs:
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
        hostport = hostport.split("?", 1)[0]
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
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "trojan",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "password": unquote(parsed.username or ""),
    }
    if str(parsed.port) == "443" or (qs.get("security") or [""])[0].lower() == "tls":
        tls = _build_tls_from_qs(qs, parsed.hostname)
        if tls:
            out["tls"] = tls
    net_type = (qs.get("type") or [""])[0].lower()
    if net_type in ("ws", "grpc", "http"):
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
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    security = (qs.get("security") or ["none"])[0].lower()
    is_reality = security == "reality"

    out: dict = {
        "type": "vless",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": unquote(parsed.username or ""),
        "packet_encoding": "xudp",
    }
    flow = (qs.get("flow") or [""])[0].strip()
    if flow:
        out["flow"] = flow

    if str(parsed.port) == "443" or security in ("tls", "reality"):
        tls = _build_tls_from_qs(qs, parsed.hostname, force_reality=is_reality)
        if is_reality and not tls:
            return None
        if tls:
            out["tls"] = tls

    net_type = (qs.get("type") or [""])[0].lower()
    if net_type in ("ws", "grpc", "http"):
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
        "alter_id": aid,
    }
    if str(port) == "443" or str(payload.get("tls") or "").lower() in ("tls", "1", "true"):
        sni = str(payload.get("sni") or payload.get("host") or server).strip()
        if sni:
            out["tls"] = {
                "enabled": True,
                "server_name": sni,
                "insecure": True,
            }
    net = str(payload.get("net") or "").lower()
    if net in ("ws", "grpc", "http"):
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
    return out


def parse_tuic_link(line: str, fallback_tag: str) -> dict | None:
    raw = line.strip()
    if not raw.startswith("tuic://"):
        return None
    parsed = urlparse(raw)
    if not parsed.hostname or not parsed.port or not _is_valid_port(int(parsed.port)):
        return None
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "tuic",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "congestion_control": (qs.get("congestion_control") or ["bbr"])[0].strip() or "bbr",
        "udp_relay_mode": (qs.get("udp_relay_mode") or ["native"])[0].strip() or "native",
        "zero_rtt_handshake": False,
        "heartbeat": "10s",
        "network": "tcp",
    }
    tls = _build_tls_from_qs(qs, parsed.hostname)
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
    tag = unquote(parsed.fragment).strip() or fallback_tag
    qs = parse_qs(parsed.query)
    out: dict = {
        "type": "hysteria2",
        "tag": tag,
        "server": parsed.hostname,
        "server_port": int(parsed.port),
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
    tls = _build_tls_from_qs(qs, parsed.hostname)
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

    if "|" in line:
        parts = [p.strip() for p in line.split("|") if p.strip()]
        if len(parts) < 2:
            return None

        server, port, port_idx = _extract_host_and_port(parts, line)
        if not server or not port or not _is_valid_port(port):
            return None

        remaining = [p for i, p in enumerate(parts) if p != server and i != port_idx]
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
    if s.startswith("tuic://"):
        return parse_tuic_link(s, fallback_tag)
    if s.startswith(("hysteria2://", "hy2://")):
        return parse_hy2_link(s, fallback_tag)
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
    reserved = {"PROXY", "AUTO", "DIRECT", "BLOCK", "انتخابگر دستی", "@SiNAVM"}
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


def default_structure() -> dict:
    return {
        "log": {"level": "info"},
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
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
                "platform": {
                    "http_proxy": {
                        "enabled": True,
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
        ],
        "outbounds": [
            {"type": "selector", "tag": "PROXY", "outbounds": []},
            {
                "type": "urltest",
                "tag": "AUTO",
                "outbounds": [],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "10m",
                "tolerance": 50,
            },
            {"type": "direct", "tag": "DIRECT"},
            {"type": "block", "tag": "BLOCK"},
        ],
        "route": {
            "default_domain_resolver": "local-dns",
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "DIRECT"},
                {"domain_suffix": [".ir"], "outbound": "DIRECT"},
            ],
            "final": "PROXY",
            "auto_detect_interface": True,
        },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "default_mode": "rule",
            }
        },
    }


def build_config(proxies: list[dict]) -> dict:
    if STRUCTURE_JSON_PATH.exists():
        structure = json.loads(STRUCTURE_JSON_PATH.read_text(encoding="utf-8"))
    else:
        structure = default_structure()

    outbounds_base = structure.get("outbounds") if isinstance(structure.get("outbounds"), list) else []
    selector = dict(outbounds_base[0]) if len(outbounds_base) >= 1 and isinstance(outbounds_base[0], dict) else {
        "type": "selector",
        "tag": "PROXY",
        "outbounds": [],
    }
    urltest = dict(outbounds_base[1]) if len(outbounds_base) >= 2 and isinstance(outbounds_base[1], dict) else {
        "type": "urltest",
        "tag": "AUTO",
        "outbounds": [],
        "url": "https://www.gstatic.com/generate_204",
        "interval": "10m",
        "tolerance": 50,
    }

    proxy_tags = [p["tag"] for p in proxies]
    urltest_tag = str(urltest.get("tag") or "AUTO")
    urltest["outbounds"] = proxy_tags if proxy_tags else ["DIRECT"]

    selector_outbounds: list[str] = []
    if proxy_tags:
        selector_outbounds.append(urltest_tag)
        selector_outbounds.extend(proxy_tags)
    selector_outbounds.append("DIRECT")
    selector["outbounds"] = list(dict.fromkeys(selector_outbounds))

    tail = [item for item in outbounds_base[2:] if isinstance(item, dict)]
    if not any(item.get("type") == "direct" for item in tail):
        tail.append({"type": "direct", "tag": "DIRECT"})

    structure["outbounds"] = [selector, urltest, *proxies, *tail]
    return structure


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
