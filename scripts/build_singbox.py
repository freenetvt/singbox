import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
PROXIES_JSON_PATH = BASE_DIR / "data" / "proxies.json"
HTTP_PROXIES_TXT_PATH = BASE_DIR / "data" / "http_proxies.txt"
OUTPUT_JSON_PATH = BASE_DIR / "dist" / "singbox_config.json"

IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
PORT_SUFFIX_RE = re.compile(r"[:\s|]+(\d{2,5})\s*$")
ANY_PORT_RE = re.compile(r"(?<!\d)(\d{2,5})(?!\d)")


def _is_valid_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value.strip())
        return addr.version == 4
    except ValueError:
        return False


def _is_valid_port(value: int) -> bool:
    return 1 <= value <= 65535


def _extract_host_and_port(parts: list[str], raw_line: str) -> tuple[str | None, int | None, int | None]:
    # حالت استاندارد: parts[0] هاست و parts[1] پورت
    if len(parts) >= 2:
        cand_host = parts[0].strip()
        try:
            cand_port = int(parts[1].strip())
        except ValueError:
            cand_port = None
        if cand_host and (_is_valid_ipv4(cand_host) or DOMAIN_RE.fullmatch(cand_host)) and cand_port and _is_valid_port(cand_port):
            return cand_host, cand_port, 1

    # تشخیص هوشمند در ستون‌های جابه‌جا یا ترکیبی (مثل @Freenetvt👍8080 | 92.38.180.30 | ...)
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
            # اگر آیتم شبیه تگ متنی/ایموجی یا شامل @ یا فضای فارسی باشد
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

    if line.startswith("http://"):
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


def load_http_proxies(path: Path) -> list[dict]:
    if not path.exists():
        return []
    proxies: list[dict] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines, start=1):
        parsed = parse_http_line(line, f"HTTP-{idx}")
        if parsed:
            proxies.append(parsed)
    return proxies


def ensure_unique_tags(proxies: list[dict]) -> list[dict]:
    seen_tags: set[str] = set()
    reserved = {"PROXY", "AUTO", "DIRECT", "BLOCK", "dns-out"}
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
    urltest_members = proxy_tags if proxy_tags else ["DIRECT"]

    outbounds: list[dict] = [
        {
            "type": "selector",
            "tag": "PROXY",
            "outbounds": selector_members,
            "default": "AUTO" if proxy_tags else "DIRECT",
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
        "outbounds": outbounds,
        "route": {
            "final": "PROXY",
        },
    }


def main() -> None:
    json_proxies = load_json_proxies(PROXIES_JSON_PATH)
    http_proxies = load_http_proxies(HTTP_PROXIES_TXT_PATH)
    combined = ensure_unique_tags(json_proxies + http_proxies)

    config = build_config(combined)
    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"Loaded {len(json_proxies)} from proxies.json and "
        f"{len(http_proxies)} from http_proxies.txt -> "
        f"Total {len(combined)} proxies written to {OUTPUT_JSON_PATH}"
    )


if __name__ == "__main__":
    main()
