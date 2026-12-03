import json
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
PROXIES_JSON_PATH = BASE_DIR / "data" / "proxies.json"
HTTP_PROXIES_TXT_PATH = BASE_DIR / "data" / "http_proxies.txt"
OUTPUT_JSON_PATH = BASE_DIR / "dist" / "singbox_config.json"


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
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 2:
            return None
        server = parts[0]
        try:
            port = int(parts[1])
        except ValueError:
            return None
        username = parts[2] if len(parts) >= 3 else ""
        password = parts[3] if len(parts) >= 4 else ""
        tag = parts[4] if len(parts) >= 5 and parts[4] else fallback_tag

        if not server or not port:
            return None

        outbound: dict = {
            "type": "http",
            "tag": tag,
            "server": server,
            "server_port": port,
        }
        return attach_auth(outbound, username, password)

    if line.startswith("http://"):
        parsed = urlparse(line)
        if not parsed.hostname or not parsed.port:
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
    if not server or not port:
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
