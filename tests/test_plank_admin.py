"""Tests for plank-admin.  AD is the ldap3 MOCK_SYNC strategy; the broker is a fake AF_UNIX HTTP server."""
import base64
import http.client
import io
import json
import os
import socketserver
import struct
import sys
import threading
import uuid
import zlib

import ldap3
import pytest
from PIL import Image

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import server as S  # noqa: E402

ORIGIN = "https://plank-admin.example.org:8443"
BASE = "DC=example,DC=org"
PLANK_OU = "OU=PLANK,OU=Company," + BASE
HOSTS_DN = "CN=PLANK-Hosts," + PLANK_OU
ADMIN_DN = "CN=EXAMPLE-PLANK-Admins,OU=Company," + BASE
OPS_DN = "CN=Ops,OU=Company," + BASE
ARTISTS_DN = "CN=Artists,OU=Company," + BASE
SECURITY = -2147483646
DISTRIBUTION = 2

GUIDS = {}


def guid(name):
    return GUIDS.setdefault(name, uuid.uuid5(uuid.NAMESPACE_DNS, name + ".example.org"))


def add(conn, dn, name, classes, **attrs):
    a = {"objectClass": classes, "objectGUID": guid(name).bytes_le}
    a.update(attrs)
    conn.strategy.add_entry(dn, a)


def user_dn(sam):
    return "CN=%s,OU=Users,%s" % (sam, BASE)


def build_ad():
    srv = ldap3.Server("mock-ad")
    c = ldap3.Connection(srv, user="setup", password="x", client_strategy=ldap3.MOCK_SYNC)
    U = ["top", "person", "organizationalPerson", "user"]
    G = ["top", "group"]
    for sam, uac in (("alice", 512), ("bob", 512), ("carol", 512), ("mallory", 512), ("erin", 512), ("dave", 514)):
        add(c, user_dn(sam), sam, U, sAMAccountName=sam, cn=sam, displayName=sam.title(), userAccountControl=uac,
            userPassword="pw-" + sam)
    add(c, user_dn("svc-plank-admin"), "svc", U, sAMAccountName="svc-plank-admin", cn="svc-plank-admin", userPassword="svcpw")
    for host in ("WS01", "WS02"):
        add(c, "CN=%s,OU=Computers,%s" % (host, BASE), host, U + ["computer"], sAMAccountName=host + "$", cn=host,
            dNSHostName=host.lower() + ".example.org", userAccountControl=4096)
    add(c, "CN=STRAY,OU=Computers," + BASE, "STRAY", U + ["computer"], sAMAccountName="STRAY$", cn="STRAY")
    add(c, ADMIN_DN, "admins", G, cn="EXAMPLE-PLANK-Admins", groupType=SECURITY, member=[user_dn("alice"), OPS_DN])
    add(c, OPS_DN, "ops", G, cn="Ops", groupType=SECURITY, member=[user_dn("erin")])
    add(c, ARTISTS_DN, "artists", G, cn="Artists", groupType=SECURITY, member=[user_dn("bob")])
    add(c, HOSTS_DN, "hosts", G, cn="PLANK-Hosts", groupType=SECURITY,
        member=["CN=WS01,OU=Computers," + BASE, "CN=WS02,OU=Computers," + BASE])
    add(c, "CN=PLANK-WS01," + PLANK_OU, "g-ws01", G, cn="PLANK-WS01", groupType=SECURITY, member=[user_dn("alice")])
    add(c, "CN=PLANK-AllHosts," + PLANK_OU, "g-all", G, cn="PLANK-AllHosts", groupType=SECURITY, member=[ARTISTS_DN])
    add(c, "CN=PLANK-WS02," + PLANK_OU, "g-ws02-dist", G, cn="PLANK-WS02", groupType=DISTRIBUTION)
    add(c, "CN=PLANK-GHOST," + PLANK_OU, "g-ghost", G, cn="PLANK-GHOST", groupType=SECURITY)
    add(c, "CN=Domain Admins,CN=Users," + BASE, "da", G, cn="Domain Admins", groupType=SECURITY)
    add(c, "CN=PLANK-WS01,CN=Users," + BASE, "evil-ws01", G, cn="PLANK-WS01", groupType=SECURITY)
    c.open()
    return srv, c


class FakeBroker(object):
    def __init__(self, path):
        from http.server import BaseHTTPRequestHandler
        outer = self
        self.refreshes = 0
        self.down = False

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, obj, code=200):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                if self.path == "/v1/admin/status":
                    self.reply({"generated_unix": 1, "cache_ttl_secs": 60, "sessions": [], "hosts": [
                        {"id": "ws01", "name": "WS01", "online": True, "busy": False, "connected_users": ["alice"]}]})
                elif self.path.startswith("/v1/admin/users/"):
                    self.reply({"state": "ok", "groups": ["PLANK-WS01"], "hosts": ["WS01"]})
                else:
                    self.reply({}, 404)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                if self.path == "/v1/admin/refresh":
                    outer.refreshes += 1
                    self.reply({"ok": True})
                else:
                    self.reply({}, 404)

        class Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        self.srv = Srv(path, H)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class Client(object):
    def __init__(self, port):
        self.port, self.cookie, self.csrf = port, None, None

    def req(self, method, path, body=None, headers=None, raw=None, origin=True, token=True, xhdr=True, ctype=True):
        h = {}
        if origin:
            h["Origin"] = ORIGIN
        if method == "POST" and xhdr:
            h["X-PLANK-Admin"] = "1"
        if self.cookie:
            h["Cookie"] = S.COOKIE + "=" + self.cookie
        if method == "POST" and token and self.csrf:
            h["X-CSRF-Token"] = self.csrf
        data = raw if raw is not None else (json.dumps(body or {}).encode() if method == "POST" else None)
        if method == "POST" and ctype:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        payload = r.read()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        try:
            j = json.loads(payload)
        except ValueError:
            j = None
        return r.status, j, hdrs, payload

    def login(self, user, pw=None):
        st, j, hd, _ = self.req("POST", "/api/login", {"username": user, "password": pw if pw is not None else "pw-" + user})
        if st == 200:
            self.cookie = hd["set-cookie"].split(";")[0].split("=", 1)[1]
            self.csrf = self.req("GET", "/api/me")[1]["csrf"]
        return st, j, hd


@pytest.fixture
def env(tmp_path, monkeypatch):
    cred = tmp_path / "cred"
    cred.mkdir()
    (cred / "ad-bind").write_text("svcpw\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred))
    now = [1_800_000_000.0]
    monkeypatch.setattr(S, "clock", lambda: now[0])
    thumbs = tmp_path / "thumbs"
    thumbs.mkdir()
    sock = str(tmp_path / "b.sock")
    broker = FakeBroker(sock)
    cfg = S.Config({
        "server": {"public_origin": ORIGIN, "allow_insecure_http": "true", "state_dir": str(tmp_path / "state"),
                   "listen": "127.0.0.1", "port": "0"},
        "ldap": {"uri": "ldaps://dc.example.org", "ca_file": "/nonexistent", "domain": "example.org", "base_dn": BASE,
                 "user_base_dn": BASE, "plank_ou_dn": PLANK_OU, "hosts_group_dn": HOSTS_DN,
                 "admin_group_dn": ADMIN_DN, "bind_user": "svc-plank-admin@example.org"},
        "broker": {"admin_socket": sock}, "thumbnails": {"directory": str(thumbs)}})
    ad, setup = build_ad()
    d = S.Directory(cfg, connect=lambda u, p: ldap3.Connection(
        ad, user=user_dn(u.split("@")[0]), password=p, client_strategy=ldap3.MOCK_SYNC))
    d.paged, d.chain_mode = False, "walk"
    app = S.App(cfg, directory=d)
    srv = S.make_server(cfg, app=app, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    class E(object):
        pass
    e = E()
    e.now, e.cfg, e.app, e.broker, e.setup, e.thumbs = now, cfg, app, broker, setup, thumbs
    e.port = srv.server_address[1]
    e.client = lambda: Client(e.port)
    e.admin = lambda: _signed(e, "alice")
    e.members = lambda name: sorted(
        m for m in _members(setup, "CN=%s,%s" % (name, PLANK_OU)))
    yield e
    srv.shutdown()
    srv.server_close()
    broker.stop()


def _signed(e, user):
    c = e.client()
    assert c.login(user)[0] == 200
    return c


def _members(conn, dn):
    ent = conn.strategy.connection.server.dit[ldap3.utils.dn.safe_dn(dn)] if False else None
    conn.search(dn, "(objectClass=*)", search_scope=ldap3.BASE, attributes=["member"])
    return [m.lower() for m in (conn.response[0]["attributes"].get("member") or [])]


def host_group(state, name):
    return [h for h in state["directory"]["hosts"] if h["name"] == name][0]["group"]


def person(sam):
    return str(guid(sam))


# ---------------------------------------------------------------------------------------------- sign-in
def test_non_admin_refused(env, capsys):
    c = env.client()
    st, j, hd = c.login("mallory")                        # right password, not in the admin group
    assert st == 403 and "set-cookie" not in hd
    assert c.req("GET", "/api/state")[0] == 401
    assert '"audit": "plank-admin"' in capsys.readouterr().out


def test_admin_login_cookie_and_nested_group(env):
    c = env.client()
    st, j, hd = c.login("erin")                           # admin through nested Ops group
    assert st == 200 and j["user"]["user"] == "erin"
    ck = hd["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
        assert flag in ck
    st, me, hd2, _ = c.req("GET", "/api/me")
    assert me["csrf"] and "no-store" in hd2["cache-control"]
    assert "default-src 'self'" in hd2["content-security-policy"] and "frame-ancestors 'none'" in hd2["content-security-policy"]


def test_empty_and_bad_passwords(env):
    c = env.client()
    assert c.req("POST", "/api/login", {"username": "alice", "password": ""})[0] == 400
    assert c.login("alice", "wrong")[0] == 401
    assert c.req("POST", "/api/login", {"username": "a*)(uid=*", "password": "x"})[0] == 400


def test_login_limit_3_failures(env):
    c = env.client()
    for _ in range(3):
        assert c.login("alice", "bad")[0] == 401
    assert c.login("alice")[0] == 429                      # even the right password now
    env.now[0] += 31 * 60
    assert c.login("alice")[0] == 200


def test_sessions_hashed_in_db(env):
    c = env.admin()
    import sqlite3
    rows = sqlite3.connect(env.cfg.db_path).execute("SELECT token_hash FROM sessions").fetchall()
    assert rows and all(c.cookie not in r[0] and len(r[0]) == 64 for r in rows)


# ---------------------------------------------------------------------------------------------- CSRF
def test_csrf_failure_paths(env):
    c = env.admin()
    body = {"group_guid": person("g-ws01"), "member_guid": person("carol"), "op": "add"}
    assert c.req("POST", "/api/membership", body, xhdr=False)[0] == 403                       # header missing
    assert c.req("POST", "/api/membership", body, headers={"Origin": "https://evil.example.com"})[0] == 403
    assert c.req("POST", "/api/membership", body, origin=False)[0] == 403                    # no Origin, no Sec-Fetch
    assert c.req("POST", "/api/membership", body, origin=False, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert c.req("POST", "/api/membership", body, token=False)[0] == 403                      # token missing
    assert c.req("POST", "/api/membership", body, headers={"X-CSRF-Token": "nope"})[0] == 403  # token wrong
    assert c.req("POST", "/api/membership", body, ctype=False)[0] == 415                      # not JSON
    assert env.members("PLANK-WS01") == [user_dn("alice").lower()]                            # nothing changed
    # a good same-origin Sec-Fetch-Site request without Origin is fine
    assert c.req("POST", "/api/membership", body, origin=False, headers={"Sec-Fetch-Site": "same-origin"})[0] == 200


def test_csrf_applies_to_login_and_logout(env):
    c = env.client()
    assert c.req("POST", "/api/login", {"username": "alice", "password": "pw-alice"}, xhdr=False)[0] == 403
    assert c.req("POST", "/api/login", {"username": "alice", "password": "pw-alice"}, headers={"Origin": "https://x.example"})[0] == 403
    c = env.admin()
    assert c.req("POST", "/api/logout", token=False)[0] == 403
    assert c.req("POST", "/api/logout")[0] == 200
    assert c.req("GET", "/api/state")[0] == 401


# ---------------------------------------------------------------------------------------------- read model
def test_state_model(env):
    c = env.admin()
    st, j, _, _ = c.req("GET", "/api/state")
    assert st == 200
    d = j["directory"]
    assert [h["name"] for h in d["hosts"]] == ["WS01", "WS02"]        # STRAY is not in PLANK-Hosts
    ws01 = d["hosts"][0]
    assert not ws01["group_missing"] and [m["sam"] for m in ws01["group"]["members"]] == ["alice"]
    ws02 = d["hosts"][1]                                                    # its group is a distribution group
    assert ws02["group_missing"] and "New-ADGroup -Name 'PLANK-WS02'" in ws02["ps_hint"] and PLANK_OU in ws02["ps_hint"]
    ag = d["all_hosts"]
    assert [b["name"] for b in d["broad"]] == ["Artists"]
    eff = {e["sam"]: e for e in ag["effective"]}
    assert eff["bob"]["via"] == ["Artists"] and not eff["bob"]["direct"]
    assert j["broker"]["ok"] and j["broker"]["hosts"][0]["connected_users"] == ["alice"]


def test_people_picker_and_verify(env):
    c = env.admin()
    st, j, _, _ = c.req("GET", "/api/people?q=car")
    assert [p["sam"] for p in j["people"]] == ["carol"]
    assert c.req("GET", "/api/people?q=a")[1]["people"] == []              # too short
    assert all(p["type"] != "computer" for p in c.req("GET", "/api/people?q=ws01")[1]["people"])
    assert c.req("GET", "/api/verify/alice")[1]["hosts"] == ["WS01"]
    assert c.req("GET", "/api/verify/..%2Fx")[0] == 404


def test_broker_down_is_reported_not_fatal(env):
    c = env.admin()
    env.broker.stop()
    os.unlink(env.cfg.broker_socket) if os.path.exists(env.cfg.broker_socket) else None
    st, j, _, _ = c.req("GET", "/api/state")
    assert st == 200 and j["broker"]["ok"] is False
    assert c.req("GET", "/api/verify/alice")[0] == 502


# ---------------------------------------------------------------------------------------------- writes
@pytest.mark.parametrize("group", ["da", "evil-ws01", "hosts", "g-ghost", "g-ws02-dist", "artists", "admins"])
def test_crafted_writes_rejected(env, group, capsys):
    c = env.admin()
    before = {n: _members(env.setup, dn) for n, dn in
              (("hosts", HOSTS_DN), ("da", "CN=Domain Admins,CN=Users," + BASE), ("admins", ADMIN_DN))}
    for op in ("add", "remove"):
        st, j, _, _ = c.req("POST", "/api/membership", {"group_guid": person(group), "member_guid": person("carol"), "op": op})
        assert st == 403, (group, op, j)
    after = {n: _members(env.setup, dn) for n, dn in
             (("hosts", HOSTS_DN), ("da", "CN=Domain Admins,CN=Users," + BASE), ("admins", ADMIN_DN))}
    assert before == after
    assert "rejected" in capsys.readouterr().out


def test_bad_member_and_input_rejected(env):
    c = env.admin()
    g = person("g-ws01")
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("WS01"), "op": "add"})[0] == 403   # computer
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("g-ws01"), "op": "add"})[0] == 403  # itself
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": str(uuid.uuid4()), "op": "add"})[0] == 403  # unknown
    assert c.req("POST", "/api/membership", {"group_guid": "x", "member_guid": person("carol"), "op": "add"})[0] == 400
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("carol"), "op": "drop"})[0] == 400
    assert env.members("PLANK-WS01") == [user_dn("alice").lower()]


def test_add_remove_idempotent_and_refresh(env, capsys):
    c = env.admin()
    body = {"group_guid": person("g-ws01"), "member_guid": person("carol"), "op": "add"}
    st, j, _, _ = c.req("POST", "/api/membership", body)
    assert st == 200 and j["changed"] is True and j["broker_refreshed"] is True
    assert user_dn("carol").lower() in env.members("PLANK-WS01")
    assert c.req("POST", "/api/membership", body)[1]["changed"] is False
    assert env.members("PLANK-WS01").count(user_dn("carol").lower()) == 1
    body["op"] = "remove"
    assert c.req("POST", "/api/membership", body)[1]["changed"] is True
    assert c.req("POST", "/api/membership", body)[1]["changed"] is False
    assert user_dn("carol").lower() not in env.members("PLANK-WS01")
    assert env.broker.refreshes >= 2
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    ops = [(a["op"], a["result"]) for a in out if a["op"] in ("add", "remove")]
    assert ("add", "changed") in ops and ("add", "no-op") in ops and ("remove", "changed") in ops
    assert all(a["audit"] == "plank-admin" and a["actor"] for a in out)


def test_nest_group_into_per_host_group(env):
    c = env.admin()
    st, j, _, _ = c.req("POST", "/api/membership", {"group_guid": person("g-ws01"), "member_guid": person("artists"), "op": "add"})
    assert st == 200 and j["changed"]
    eff = {e["sam"]: e for e in host_group(c.req("GET", "/api/state")[1], "WS01")["effective"]}
    assert eff["bob"]["via"] == ["Artists"]


# ---------------------------------------------------------------------------------------------- session lifetime
def test_session_idle_expiry(env):
    c = env.admin()
    env.now[0] += 25 * 60
    assert c.req("GET", "/api/me")[1]["user"]              # activity resets the idle timer
    env.now[0] += 25 * 60
    assert c.req("GET", "/api/me")[1]["user"]
    env.now[0] += 31 * 60
    assert c.req("GET", "/api/state")[0] == 401
    assert c.req("GET", "/api/me")[1]["user"] is None


def test_session_absolute_expiry(env):
    c = env.admin()
    for _ in range(23):                                    # 23 x 20 min = 7 h 40 min, always active
        env.now[0] += 20 * 60
        assert c.req("GET", "/api/state")[0] == 200
    env.now[0] += 25 * 60                                  # crosses 8 h
    assert c.req("GET", "/api/state")[0] == 401


def test_admin_revalidated_every_60s(env):
    c = env.admin()
    # remove alice from the admin group directly in AD
    env.setup.modify(ADMIN_DN, {"member": [(ldap3.MODIFY_DELETE, [user_dn("alice")])]})
    env.now[0] += 30
    assert c.req("GET", "/api/state")[0] == 200            # inside the 60 s window, cached
    env.now[0] += 31
    assert c.req("GET", "/api/state")[0] == 401            # re-checked, revoked
    assert c.req("GET", "/api/me")[1]["user"] is None


# ---------------------------------------------------------------------------------------------- images
def png_bytes(size=(64, 48), mode="RGB", color=(200, 30, 30), **save):
    b = io.BytesIO()
    Image.new(mode, size, color).save(b, "PNG", **save)
    return b.getvalue()


def jpeg_with_exif(marker=b"SECRET-GPS-MARKER"):
    from PIL import Image as I
    im = I.new("RGB", (300, 100), (10, 120, 200))
    ex = I.Exif()
    ex[0x010E] = marker.decode()           # ImageDescription
    ex[0x013B] = "Casey Artist"            # Artist
    ex[0x0112] = 6                         # orientation: rotate 270 -> should be applied then dropped
    b = io.BytesIO()
    im.save(b, "JPEG", exif=ex.tobytes())
    return b.getvalue()


def check_clean_png(data):
    assert data[:8] == S.PNG_SIG and len(data) <= S.THUMB_MAX_BYTES
    im = Image.open(io.BytesIO(data))
    assert im.size == (256, 256) and im.format == "PNG"
    assert set(im.info) <= {"transparency"} or not im.info
    for chunk in (b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"iCCP", b"tIME"):
        assert chunk not in data
    return im


def test_process_image_ok_png_and_jpeg():
    check_clean_png(S.process_image(png_bytes()))
    check_clean_png(S.process_image(png_bytes(mode="RGBA", color=(1, 2, 3, 40))))


def test_process_image_exif_stripped_and_orientation_applied():
    out = S.process_image(jpeg_with_exif())
    check_clean_png(out)
    assert b"SECRET-GPS-MARKER" not in out and b"Casey" not in out


def test_process_image_rejects_svg_gif_other():
    svg = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    gif = io.BytesIO()
    Image.new("P", (8, 8)).save(gif, "GIF")
    for bad in (svg, gif.getvalue(), b"GIF89a....", b"", b"%PDF-1.4", b"RIFFxxxxWEBPVP8 ", b"BM" + b"\0" * 100):
        with pytest.raises(S.ImageRejected):
            S.process_image(bad)


def test_process_image_bomb_rejected():
    big = png_bytes(size=(20000, 20000), mode="1", color=0, compress_level=9)   # 400 Mpx, tiny on the wire
    assert len(big) < 1_000_000
    with pytest.raises(S.ImageRejected):
        S.process_image(big)
    # a PNG whose IHDR lies about its size must not blow up either
    raw = bytearray(png_bytes())
    raw[16:24] = struct.pack(">II", 60000, 60000)
    raw[29:33] = struct.pack(">I", zlib.crc32(bytes(raw[12:29])) & 0xFFFFFFFF)
    with pytest.raises(S.ImageRejected):
        S.process_image(bytes(raw))


def test_process_image_too_large_upload_and_truncated():
    with pytest.raises(S.ImageRejected):
        S.process_image(S.PNG_SIG + b"\0" * (S.MAX_UPLOAD + 1))
    with pytest.raises(S.ImageRejected):
        S.process_image(png_bytes()[:40])


def test_process_image_polyglot_trailer_dropped():
    zipish = b"PK\x03\x04<script>alert('POLYGLOT-MARKER')</script>"
    for src in (png_bytes() + zipish, jpeg_with_exif() + zipish):
        out = S.process_image(src)
        check_clean_png(out)
        assert b"POLYGLOT-MARKER" not in out and b"PK\x03\x04" not in out


def test_process_image_noise_fits_128k():
    import random
    rnd = random.Random(1)
    im = Image.frombytes("RGB", (256, 256), bytes(rnd.getrandbits(8) for _ in range(256 * 256 * 3)))
    b = io.BytesIO()
    im.save(b, "PNG")
    check_clean_png(S.process_image(b.getvalue()))


def b64(b):
    return base64.b64encode(b).decode()


def test_thumbnail_upload_replace_delete(env):
    c = env.admin()
    st, j, _, _ = c.req("POST", "/api/thumbnail", {"host": "WS01", "op": "set", "image_b64": b64(jpeg_with_exif())})
    assert st == 200
    p = env.thumbs / "ws01.png"
    assert p.exists() and oct(p.stat().st_mode & 0o777) == "0o640"
    check_clean_png(p.read_bytes())
    assert [x.name for x in env.thumbs.iterdir()] == ["ws01.png"]          # no temp files left
    assert c.req("GET", "/thumb/ws01.png")[3] == p.read_bytes()
    assert [h for h in c.req("GET", "/api/state")[1]["directory"]["hosts"] if h["name"] == "WS01"][0]["thumb"] > 0
    assert c.req("POST", "/api/thumbnail", {"host": "WS01", "op": "delete"})[0] == 200
    assert not p.exists() and c.req("GET", "/thumb/ws01.png")[0] == 404


def test_thumbnail_endpoint_rejects(env):
    c = env.admin()
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"/>'
    assert c.req("POST", "/api/thumbnail", {"host": "WS01", "op": "set", "image_b64": b64(svg)})[0] == 422
    assert c.req("POST", "/api/thumbnail", {"host": "WS01", "op": "set", "image_b64": "!!!not base64"})[0] == 400
    for host in ("STRAY", "../../etc/passwd", "ws01/../x", "NOPE"):
        assert c.req("POST", "/api/thumbnail", {"host": host, "op": "set", "image_b64": b64(png_bytes())})[0] == 404
    assert list(env.thumbs.iterdir()) == []
    assert c.req("POST", "/api/thumbnail", {"host": "WS01", "op": "set", "image_b64": b64(png_bytes())}, token=False)[0] == 403
    anon = env.client()
    assert anon.req("POST", "/api/thumbnail", {"host": "WS01", "op": "set", "image_b64": b64(png_bytes())})[0] == 401


# ---------------------------------------------------------------------------------------------- misc
def test_config_rejects_admin_group_inside_plank_ou():
    with pytest.raises(ValueError):
        S.Config({"server": {"public_origin": ORIGIN}, "ldap": {
            "uri": "ldaps://x", "domain": "example.org", "base_dn": BASE, "plank_ou_dn": PLANK_OU,
            "hosts_group_dn": HOSTS_DN, "admin_group_dn": "CN=PLANK-Admins," + PLANK_OU, "bind_user": "s@example.org"}})
    with pytest.raises(ValueError):
        S.Config({"server": {"public_origin": ORIGIN}, "ldap": {
            "uri": "ldaps://x", "domain": "example.org", "base_dn": BASE, "plank_ou_dn": PLANK_OU,
            "hosts_group_dn": HOSTS_DN, "admin_group_dn": "CN=PLANK-Admins,OU=Company," + BASE, "bind_user": "s@example.org"}})


def test_static_and_unknown(env):
    c = env.client()
    st, _, hd, body = c.req("GET", "/")
    assert st == 200 and b"/app.js" in body and "default-src 'self'" in hd["content-security-policy"]
    assert c.req("GET", "/app.js")[0] == 200
    assert c.req("GET", "/etc/passwd")[0] == 404
    assert c.req("GET", "/api/state")[0] == 401


# ---------------------------------------------------------------------------------------------- review fixes
def test_disabled_admin_revoked_at_recheck(env):
    env.setup.modify(user_dn("alice"), {"userAccountControl": [(ldap3.MODIFY_REPLACE, [514])]})
    c = env.client()
    assert c.login("alice")[0] == 403                      # a disabled admin cannot sign in either
    env.setup.modify(user_dn("alice"), {"userAccountControl": [(ldap3.MODIFY_REPLACE, [512])]})
    c = env.admin()
    env.setup.modify(user_dn("alice"), {"userAccountControl": [(ldap3.MODIFY_REPLACE, [514])]})
    env.now[0] += 61
    assert c.req("GET", "/api/state")[0] == 401


def test_ad_error_at_recheck_keeps_session(env):
    c = env.admin()
    good = env.app.dir._connect

    def broken(u, p):
        raise OSError("dc down")
    env.app.dir._connect = broken
    env.now[0] += 61
    assert c.req("GET", "/api/state")[0] == 503            # not 401: the admin is not logged out
    env.app.dir._connect = good
    assert c.req("GET", "/api/state")[0] == 200


def test_search_error_is_503_not_empty(env):
    c = env.admin()
    orig = env.app.dir._search

    def boom(*a, **k):
        raise S.DirectoryError("search failed")
    env.app.dir._search = boom
    env.app.invalidate()
    assert c.req("GET", "/api/state")[0] == 503
    env.app.dir._search = orig
    assert c.req("GET", "/api/state")[0] == 200


def test_service_connection_raises_on_errors(env):
    conn = env.app.dir._service_conn()
    assert conn.raise_exceptions is True
    conn.unbind()


def test_nesting_plank_groups_and_non_user_members_rejected(env):
    c = env.admin()
    g = person("g-ws01")
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("g-ghost"), "op": "add"})[0] == 403
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("g-all"), "op": "add"})[0] == 403
    add(env.setup, "CN=Contact,OU=Users," + BASE, "contact", ["top", "person", "organizationalPerson", "contact"],
        cn="Contact", sAMAccountName="contact")
    assert c.req("POST", "/api/membership", {"group_guid": g, "member_guid": person("contact"), "op": "add"})[0] == 403
    assert env.members("PLANK-WS01") == [user_dn("alice").lower()]


def test_poll_does_not_count_as_activity(env):
    c = env.admin()
    for _ in range(3):                                     # 3 x 11 min of polling only
        env.now[0] += 11 * 60
        st = c.req("GET", "/api/state", headers={"X-PLANK-Poll": "1"})[0]
        if st != 200:
            break
    assert st == 401                                       # idle limit (30 min) hit despite the polls
    c = env.admin()
    for _ in range(3):
        env.now[0] += 11 * 60
        assert c.req("GET", "/api/state")[0] == 200        # real activity keeps it alive


def test_audit_ip_uses_last_forwarded_entry(env, capsys):
    env.cfg.trusted_proxy = "127.0.0.1"
    c = env.client()
    c.login("alice", "wrong")
    st, _, _, _ = c.req("POST", "/api/login", {"username": "alice", "password": "pw-alice"},
                        headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.7"})
    assert st == 200
    recs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    assert recs[-1]["ip"] == "198.51.100.7"


def test_unit_file_thumbs_path_optional():
    unit = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plank-admin.service")).read()
    assert "ReadWritePaths=/var/lib/plank-admin -/var/lib/plank-thumbs" in unit


def test_refused_write_is_503_with_audit_line(env, capsys):
    c = env.admin()
    real = env.app.dir._service_conn

    def conn_denied():
        conn = real()

        def modify(*a, **k):
            raise ldap3.core.exceptions.LDAPInsufficientAccessRightsResult(
                result=50, description="insufficientAccessRights", dn="", message="", response_type="modifyResponse", response=None)
        conn.modify = modify
        return conn
    env.app.dir._service_conn = conn_denied
    st, j, _, _ = c.req("POST", "/api/membership", {"group_guid": person("g-ws01"), "member_guid": person("carol"), "op": "add"})
    assert st == 503
    recs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    assert any(r["op"] == "add" and r["result"].startswith("refused") and "insufficientAccessRights" in r["result"] for r in recs)
    assert user_dn("carol").lower() not in env.members("PLANK-WS01")


def test_already_exists_from_ad_exception_is_success(env):
    c = env.admin()
    real = env.app.dir._service_conn

    def conn_exists():
        conn = real()

        def modify(*a, **k):
            raise ldap3.core.exceptions.LDAPEntryAlreadyExistsResult(
                result=68, description="entryAlreadyExists", dn="", message="", response_type="modifyResponse", response=None)
        conn.modify = modify
        return conn
    env.app.dir._service_conn = conn_exists
    st, j, _, _ = c.req("POST", "/api/membership", {"group_guid": person("g-ws01"), "member_guid": person("carol"), "op": "add"})
    assert st == 200 and j["changed"] is False


def test_disabled_accounts_hidden_everywhere(env):
    # carol: direct member of PLANK-WS01; dave-like leaver nested in Artists; both disabled
    def disable(sam):
        env.setup.modify(user_dn(sam), {"userAccountControl": [(ldap3.MODIFY_REPLACE, [514])]})
    c = env.admin()
    before = c.req("GET", "/api/state")[1]["directory"]
    n_before = [m for m in before["all_hosts"]["members"] if m["name"] == "Artists"][0]["count"]
    assert c.req("POST", "/api/membership", {"group_guid": host_group(before and {"directory": before}, "WS01")["guid"],
                                             "member_guid": person("carol"), "op": "add"})[0] == 200
    disable("carol")
    disable("bob")                                            # bob reaches everything via Artists
    d = c.req("GET", "/api/state")[1]["directory"]
    ws01 = host_group({"directory": d}, "WS01")
    assert "carol" not in [m["sam"] for m in ws01["members"]]
    assert "carol" not in [e["sam"] for e in ws01["effective"]]
    assert [m["sam"] for m in ws01["disabled_members"]] == ["carol"]
    assert "bob" not in [e["sam"] for e in d["all_hosts"]["effective"]]
    art = [m for m in d["all_hosts"]["members"] if m["name"] == "Artists"][0]
    assert art["count"] == n_before - 1 and "bob" not in art["users"]
    assert c.req("GET", "/api/people?q=car")[1]["people"] == []
    # the safe removal path still works for a disabled direct member
    assert c.req("POST", "/api/membership", {"group_guid": ws01["guid"], "member_guid": person("carol"), "op": "remove"})[0] == 200
    d = c.req("GET", "/api/state")[1]["directory"]
    assert host_group({"directory": d}, "WS01")["disabled_members"] == []


# ---------------------------------------------------------------------------------------------- machines feed
TOK = "t0ken-for-machines-feed"


def _enable_feed(env, tmp_path_cred=None, token=TOK):
    cred = os.environ["CREDENTIALS_DIRECTORY"]
    with open(os.path.join(cred, "machines-token"), "w") as f:
        f.write(token + "\n")
    env.cfg.machines_enabled = True
    env.app.machines_token = env.app._load_machines_token()


def _feed(env, token=TOK, headers=None):
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    return env.client().req("GET", "/api/v1/machines", headers=h, origin=False)


def test_machines_feature_off_404(env):
    assert _feed(env)[0] == 404                       # no section configured
    env.cfg.machines_enabled = True                   # section present but credential missing
    env.app.machines_token = env.app._load_machines_token()
    assert env.app.machines_token is None and _feed(env)[0] == 404


def test_machines_no_and_wrong_token_401(env):
    _enable_feed(env)
    assert _feed(env, token=None)[0] == 401
    assert _feed(env, token="wrong")[0] == 401
    assert _feed(env, token=TOK + "x")[0] == 401
    st, j, hd, raw = env.client().req("GET", "/api/v1/machines", headers={"Authorization": TOK}, origin=False)
    assert st == 401 and TOK.encode() not in raw


def test_machines_proxied_and_foreign_peer_403(env):
    _enable_feed(env)
    for hdr in ("X-Forwarded-For", "Forwarded", "X-Real-IP"):
        assert _feed(env, headers={hdr: "10.1.2.3"})[0] == 403
    env.cfg.trusted_proxy = "127.0.0.1"               # the peer is the trusted proxy
    assert _feed(env)[0] == 403
    env.cfg.trusted_proxy = ""
    assert _feed(env)[0] == 200
    env.cfg.machines_allowed_peers = [S.ipaddress.ip_network("10.0.0.0/8")]
    assert _feed(env)[0] == 403                       # loopback no longer allowed


def test_machines_happy_path_shape_headers_no_session(env):
    _enable_feed(env)
    st, j, hd, _ = _feed(env)
    assert st == 200 and "set-cookie" not in hd
    assert "no-store" in hd["cache-control"] and "default-src 'self'" in hd["content-security-policy"]
    assert set(j) == {"generated_unix", "hosts"} and isinstance(j["generated_unix"], int)
    assert j["hosts"] == [{"name": "ws01", "online": True, "busy": False, "connected_users": ["alice"],
                           "assigned_users": ["alice"], "assigned_groups": [], "all_hosts_users_excluded": True}]
    with env.app.db() as con:
        assert con.execute("select count(*) from sessions").fetchone()[0] == 0


def test_machines_excludes_allhosts_and_follows_nesting(env):
    _enable_feed(env)
    env.setup.modify("CN=PLANK-WS01," + PLANK_OU, {"member": [(ldap3.MODIFY_ADD, [OPS_DN])]})
    j = _feed(env)[1]["hosts"][0]
    assert "bob" not in j["assigned_users"]           # bob is only in PLANK-AllHosts (via Artists)
    assert j["assigned_users"] == ["alice", "erin"]   # erin through nested Ops
    assert j["assigned_groups"] == ["ops"]


def test_machines_cache_60s_and_errors_503(env):
    _enable_feed(env)
    calls = []
    real = env.app.broker.status
    env.app.broker.status = lambda: calls.append(1) or real()
    assert _feed(env)[0] == 200 and _feed(env)[0] == 200
    assert len(calls) == 1
    env.now[0] += 61
    assert _feed(env)[0] == 200 and len(calls) == 2
    env.now[0] += 61

    def down():
        raise S.BrokerError("broker unreachable: secret detail")
    env.app.broker.status = down
    st, j, _, raw = _feed(env)
    assert st == 503 and j == {"error": "broker unavailable"}
    env.app.broker.status = real

    def ad_down():
        raise S.DirectoryError("ldap boom")
    env.app.dir.snapshot = ad_down
    env.app.invalidate()
    st, j, _, raw = _feed(env)
    assert st == 503 and b"Traceback" not in raw


def test_machines_host_without_group_gives_null(env):
    _enable_feed(env)
    st = {"hosts": [{"name": "WS01", "online": True}, {"name": "WS02", "online": False},
                    {"name": "STRAY", "online": True}]}
    env.app.broker.status = lambda: st
    by = {h["name"]: h for h in _feed(env)[1]["hosts"]}
    assert by["stray"]["assigned_users"] is None and by["stray"]["assigned_groups"] is None
    assert by["ws02"]["assigned_users"] is None       # no PLANK-WS02 group counted (distribution group)
    assert by["ws01"]["assigned_users"] == ["alice"] and by["ws01"]["busy"] is None
