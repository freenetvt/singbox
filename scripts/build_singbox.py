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

    # حالت ۱: فرمت جداشده با | -> server | port | user | pass | tag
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

    # حالت ۲: فرمت http://user:pass@host:port#tag یا http://host:port#tag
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

    # حالت ۳: فرمت host:port یا host:port:user:pass یا host:port::pass یا host:port#tag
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
