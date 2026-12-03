#!/usr/bin/env python3
"""
جمع‌آوری کانفیگ از مخازن مرجع، parse، فیلتر امنیتی، حذف تکراری و رتبه‌بندی اولیه.
هیچ تست شبکه‌ای انجام نمی‌شود. تست واقعی روی گوشی کاربر و با اینترنت خودش انجام می‌شود.
خروجی: out/servers.json و out/meta.json
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

REPOS = [
    "MatinGhanbari/v2ray-configs",
    "0xRadikal/Free-v2ray-Configs",
    "ShatakVPN/ConfigForge-V2Ray",
    "NiREvil/vless",
    "itsyebekhe/PSG",
    "liketolivefree/kobabi",
    "barry-far/V2ray-Config",
    "MahanKenway/Freedom-V2Ray",
    "miladtahanian/V2RayCFGDumper",
    "mehdirzfx/v2ray-sub",
]

MAX_TOTAL = 1500          # سقف تعداد سرور در خروجی
MAX_PER_HOST = 3          # سقف تعداد کانفیگ برای هر هاست
MAX_FILES_PER_REPO = 40
MAX_FILE_BYTES = 3_000_000
MIN_FILE_BYTES = 150
ALLOWED_EXT = {"", ".txt", ".sub", ".list", ".conf"}
SKIP_NAMES = {"readme", "license", "licence", "changelog", "contributing", "dockerfile",
              "makefile", "requirements", "code_of_conduct", "security"}

TOKEN = os.environ.get("GITHUB_TOKEN", "")
URI_RE = re.compile(r"(?<![a-z0-9])(?:vless|vmess|trojan|hysteria2|hy2|tuic)://[^\s\"'<>\\`]+", re.I)
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", re.I)
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


def http_get(url, headers=None, timeout=30):
    h = {"User-Agent": "vpn-pipeline"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def api_get(url):
    h = {"Accept": "application/vnd.github+json"}
    if TOKEN:
        h["Authorization"] = f"Bearer {TOKEN}"
    return json.loads(http_get(url, h))


def list_candidate_files(repo):
    info = api_get(f"https://api.github.com/repos/{repo}")
    branch = info["default_branch"]
    tree = api_get(f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1")
    files = []
    for it in tree.get("tree", []):
        if it.get("type") != "blob":
            continue
        path = it["path"]
        size = it.get("size", 0)
        base = os.path.basename(path)
        stem, ext = os.path.splitext(base)
        if base.startswith(".") or ".github" in path.split("/"):
            continue
        if stem.lower() in SKIP_NAMES or ext.lower() not in ALLOWED_EXT:
            continue
        if not (MIN_FILE_BYTES <= size <= MAX_FILE_BYTES):
            continue
        files.append((size, path))
    files.sort(reverse=True)
    return branch, [p for _, p in files[:MAX_FILES_PER_REPO]]


def b64d(s):
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def try_b64(text):
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 40 or not re.fullmatch(r"[A-Za-z0-9+/=_\-]+", compact):
        return ""
    compact = compact.replace("-", "+").replace("_", "/")
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact).decode("utf-8", "ignore")
    except Exception:
        return ""


def extract_uris(text):
    uris = URI_RE.findall(text)
    if not uris:
        uris = URI_RE.findall(try_b64(text))
    return [u.rstrip(",;)]}") for u in uris]


def good_host(host):
    if not host or host.lower() in ("localhost", "example.com"):
        return False
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                    or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return "." in host and HOST_RE.match(host) is not None


def truthy(v):
    return str(v).lower() in ("1", "true", "yes")


def flag_to_cc(name):
    m = FLAG_RE.search(name or "")
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group()) if m else ""


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
FPS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}


def is_ip(h):
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def make_tls(host, sni, sec, fp="", alpn="", pbk="", sid="", default_alpn=None):
    name = sni or ("" if is_ip(host) else host)
    if not name:
        return None  # TLS روی IP بدون SNI بدون تایید گواهی ممکن نیست
    tls = {"enabled": True, "server_name": name}
    fp = fp if fp in FPS else ""
    if sec == "reality":
        tls["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
    else:
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        a = [x for x in alpn.split(",") if x] if alpn else (default_alpn or [])
        if a:
            tls["alpn"] = a
    return tls


def make_transport(net, path, hosthdr, service, header_type=""):
    """{} یعنی بدون transport، None یعنی توسط sing-box پشتیبانی نمی‌شود (مثل xhttp)."""
    path = path or "/"
    if net in ("tcp", ""):
        return {} if header_type in ("", "none") else None
    if net == "ws":
        t = {"type": "ws", "path": path.split("?")[0] or "/"}
        m = re.search(r"[?&]ed=(\d+)", path)
        if m:
            t["max_early_data"] = int(m.group(1))
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        if hosthdr:
            t["headers"] = {"Host": hosthdr}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": service or path.strip("/")}
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path}
        if hosthdr:
            t["host"] = hosthdr
        return t
    if net in ("h2", "http"):
        t = {"type": "http", "path": path}
        if hosthdr:
            t["host"] = [hosthdr]
        return t
    return None


def parse_vmess(uri):
    d = json.loads(b64d(uri.split("://", 1)[1].split("#", 1)[0]).decode("utf-8", "ignore"))
    host, port, uid = str(d.get("add", "")), int(d.get("port", 0)), str(d.get("id", ""))
    if str(d.get("tls", "")).lower() != "tls" or not UUID_RE.match(uid):
        return None  # vmess بدون TLS رد می‌شود
    if truthy(d.get("allowInsecure", 0)) or truthy(d.get("skip-cert-verify", 0)):
        return None
    net = str(d.get("net", "tcp")).lower()
    sni = str(d.get("sni") or d.get("host") or "")
    tls = make_tls(host, sni, "tls", fp=str(d.get("fp", "")), alpn=str(d.get("alpn", "")))
    if not tls:
        return None
    path = str(d.get("path", ""))
    tr = make_transport(net, path, str(d.get("host") or sni), path, str(d.get("type", "none")))
    if tr is None:
        return None
    ob = {"type": "vmess", "server": host, "server_port": port, "uuid": uid,
          "security": str(d.get("scy") or "auto"), "alter_id": int(d.get("aid", 0) or 0), "tls": tls}
    if tr:
        ob["transport"] = tr
    return dict(proto="vmess", host=host, port=port, uid=uid, sec="tls", net=net,
                sni=sni, path=path, name=str(d.get("ps", "")), ob=ob)


def parse_generic(uri):
    scheme = uri.split("://", 1)[0].lower()
    u = urllib.parse.urlsplit(uri)
    host, port = u.hostname, u.port
    q = {k: v for k, v in urllib.parse.parse_qsl(u.query)}
    uid = urllib.parse.unquote(u.username or "")
    pw = urllib.parse.unquote(u.password) if u.password else ""
    name = urllib.parse.unquote(u.fragment or "")
    if any(truthy(q.get(k, "0")) for k in ("allowInsecure", "allow_insecure", "insecure", "skip-cert-verify")):
        return None
    if scheme == "hy2":
        scheme = "hysteria2"
    sni = q.get("sni") or q.get("peer") or ""
    hosthdr = q.get("host") or sni
    if scheme == "hysteria2":
        sec, net = "tls", "quic"
        tls = make_tls(host, sni, "tls", alpn=q.get("alpn", ""), default_alpn=["h3"])
        if not tls:
            return None
        ob = {"type": "hysteria2", "server": host, "server_port": port,
              "password": uid + (":" + pw if pw else ""), "tls": tls}
        if q.get("obfs") == "salamander" and q.get("obfs-password"):
            ob["obfs"] = {"type": "salamander", "password": q["obfs-password"]}
        elif q.get("obfs"):
            return None
    elif scheme == "tuic":
        sec, net = "tls", "quic"
        tls = make_tls(host, sni, "tls", alpn=q.get("alpn", ""), default_alpn=["h3"])
        if not tls or not pw or not UUID_RE.match(uid):
            return None
        ob = {"type": "tuic", "server": host, "server_port": port, "uuid": uid, "password": pw,
              "congestion_control": q.get("congestion_control", "bbr"),
              "udp_relay_mode": q.get("udp_relay_mode", "native"), "tls": tls}
    else:  # vless / trojan
        sec = q.get("security", "tls" if scheme == "trojan" else "").lower()
        net = q.get("type", "tcp").lower()
        if sec not in ("tls", "reality"):
            return None  # بدون رمزنگاری TLS/Reality رد می‌شود
        if sec == "reality" and not q.get("pbk"):
            return None
        if scheme == "vless" and (q.get("encryption", "none") not in ("none", "") or not UUID_RE.match(uid)):
            return None
        tls = make_tls(host, sni, sec, fp=q.get("fp", ""), alpn=q.get("alpn", ""),
                       pbk=q.get("pbk", ""), sid=q.get("sid", ""))
        if not tls:
            return None
        tr = make_transport(net, q.get("path", ""), hosthdr, q.get("serviceName", ""), q.get("headerType", ""))
        if tr is None:
            return None
        if scheme == "vless":
            ob = {"type": "vless", "server": host, "server_port": port, "uuid": uid, "tls": tls}
            if q.get("flow") and net == "tcp":
                ob["flow"] = q["flow"]
        else:
            ob = {"type": "trojan", "server": host, "server_port": port,
                  "password": uid + (":" + pw if pw else ""), "tls": tls}
        if tr:
            ob["transport"] = tr
    return dict(proto=scheme, host=host or "", port=port or 0, uid=uid + pw, sec=sec, net=net,
                sni=sni, path=q.get("path", ""), name=name, ob=ob)


def parse(uri):
    try:
        scheme = uri.split("://", 1)[0].lower()
        r = parse_vmess(uri) if scheme == "vmess" else parse_generic(uri)
        if not r:
            return None
        if not good_host(r["host"]) or not (1 <= int(r["port"]) <= 65535) or not r["uid"]:
            return None
        return r
    except Exception:
        return None


def prior_score(r):
    """امتیاز اولیه فقط برای ترتیب. تصمیم نهایی با تست روی گوشی است."""
    if r["sec"] == "reality":
        s = 100
    elif r["proto"] == "hysteria2":
        s = 80
    elif r["proto"] == "tuic":
        s = 60
    elif r["net"] in ("ws", "grpc", "xhttp", "splithttp", "httpupgrade", "h2"):
        s = 75
    elif r["proto"] == "trojan":
        s = 70
    elif r["proto"] == "vless":
        s = 55
    else:
        s = 50
    return s


def dedupe_key(r):
    raw = "|".join([r["proto"], r["host"].lower(), str(r["port"]), r["uid"], r["net"],
                    r["sni"].lower(), r["path"]])
    return hashlib.sha1(raw.encode()).hexdigest()


def fetch_repo(repo):
    out, stats = [], {"files": 0, "uris": 0}
    try:
        branch, paths = list_candidate_files(repo)
    except Exception as e:
        print(f"[!] {repo}: listing failed: {e}", file=sys.stderr)
        return out, stats

    def get(path):
        try:
            url = "https://raw.githubusercontent.com/%s/%s/%s" % (
                repo, branch, urllib.parse.quote(path))
            return http_get(url).decode("utf-8", "ignore")
        except Exception:
            return ""

    with ThreadPoolExecutor(8) as ex:
        for text in ex.map(get, paths):
            if not text:
                continue
            stats["files"] += 1
            for uri in extract_uris(text):
                stats["uris"] += 1
                r = parse(uri)
                if r:
                    out.append(r)
    return out, stats


def select(per_source):
    """سرورها را بین منابع به‌صورت نوبتی انتخاب می‌کند تا یک منبع غالب نشود."""
    seen, host_count, queues = set(), {}, []
    for items in per_source:
        uniq = []
        for r in sorted(items, key=prior_score, reverse=True):
            k = dedupe_key(r)
            if k in seen:
                continue
            seen.add(k)
            r["id"] = k[:10]
            r["ob"]["tag"] = r["id"]
            uniq.append(r)
        queues.append(uniq)
    chosen, idx = [], [0] * len(queues)
    while len(chosen) < MAX_TOTAL and any(idx[i] < len(q) for i, q in enumerate(queues)):
        for i, q in enumerate(queues):
            while idx[i] < len(q):
                r = q[idx[i]]
                idx[i] += 1
                h = r["host"].lower()
                if host_count.get(h, 0) >= MAX_PER_HOST:
                    continue
                host_count[h] = host_count.get(h, 0) + 1
                r["src"] = i
                chosen.append(r)
                break
            if len(chosen) >= MAX_TOTAL:
                break
    return chosen


def main():
    per_source, report = [], {}
    for repo in REPOS:
        items, st = fetch_repo(repo)
        per_source.append(items)
        report[repo] = {**st, "valid": len(items)}
        print(f"{repo}: files={st['files']} uris={st['uris']} valid={len(items)}")
    chosen = select(per_source)
    if not chosen:
        print("No servers collected, refusing to publish.", file=sys.stderr)
        sys.exit(1)
    now = int(time.time())
    servers = [{"id": r["id"], "proto": r["proto"], "host": r["host"], "port": int(r["port"]),
                "sec": r["sec"], "net": r["net"], "cc": flag_to_cc(r["name"]),
                "score": prior_score(r), "src": r["src"], "ob": r["ob"]}
               for r in chosen]
    by_proto = {}
    for s in servers:
        by_proto[s["proto"]] = by_proto.get(s["proto"], 0) + 1
    os.makedirs("out", exist_ok=True)
    with open("out/servers.json", "w", encoding="utf-8") as f:
        json.dump({"version": now, "servers": servers}, f, ensure_ascii=False, separators=(",", ":"))
    with open("out/meta.json", "w", encoding="utf-8") as f:
        json.dump({"version": now, "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                   "count": len(servers), "by_proto": by_proto, "sources": REPOS},
                  f, ensure_ascii=False, separators=(",", ":"))
    print(f"published {len(servers)} servers: {by_proto}")


def selftest():
    vmess = "vmess://" + base64.b64encode(json.dumps(
        {"add": "vm.example.net", "port": "443", "id": "22222222-2222-2222-2222-222222222222", "tls": "tls", "net": "ws",
         "path": "/x", "ps": "t"}).encode()).decode()
    cases = {
        "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=www.a.org&pbk=KEY&sid=01&type=tcp#%F0%9F%87%A9%F0%9F%87%AA-x": True,
        "vless://u@host.example.net:443?security=tls&allowInsecure=1&type=ws": False,
        "vless://u@192.168.1.1:443?security=tls&type=ws": False,
        "vless://u@host.example.net:443?security=none&type=tcp": False,
        "vless://u@host.example.net:443?security=reality&type=tcp": False,
        "hysteria2://pw@5.6.7.8:8443?sni=a.com#x": True,
        "hy2://pw@5.6.7.8:8443?sni=a.com&insecure=1": False,
        "trojan://pw@t.example.net:443?sni=t.example.net": True,
        vmess: True,
    }
    for uri, ok in cases.items():
        assert (parse(uri) is not None) == ok, uri
    text = "junk\n" + "\n".join(cases) + "\n"
    assert len(extract_uris(text)) == len(cases)
    assert len(extract_uris(base64.b64encode(text.encode()).decode())) == len(cases)
    assert flag_to_cc(parse(list(cases)[0])["name"]) == "DE"
    r = parse(list(cases)[0])["ob"]
    assert r["type"] == "vless" and r["tls"]["reality"]["public_key"] == "KEY"
    assert r["tls"]["utls"]["fingerprint"] == "chrome" and r["tls"]["server_name"] == "www.a.org"
    h = parse("hysteria2://pw@5.6.7.8:8443?sni=a.com&obfs=salamander&obfs-password=zz")["ob"]
    assert h["obfs"]["password"] == "zz" and h["tls"]["alpn"] == ["h3"]
    w = parse("vless://11111111-1111-1111-1111-111111111111@c.example.net:443?security=tls&sni=c.example.net&type=ws&path=%2Fp%3Fed%3D2048&host=c.example.net")["ob"]
    assert w["transport"]["path"] == "/p" and w["transport"]["max_early_data"] == 2048
    assert parse("vless://11111111-1111-1111-1111-111111111111@c.example.net:443?security=tls&sni=c.example.net&type=xhttp") is None
    assert parse("vless://11111111-1111-1111-1111-111111111111@c.example.net:443?security=tls&sni=c.example.net&type=grpc&serviceName=gs")["ob"]["transport"]["service_name"] == "gs"
    print("selftest ok")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else main()
