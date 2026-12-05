#!/usr/bin/env python3
"""plank-admin: web page to manage who may reach which PLANK host.

Reads and writes the AD groups in OU=PLANK (member attribute only), shows live status from the broker's admin
socket, and keeps per-host thumbnails.  Python stdlib http.server + ldap3 + Pillow.  Python 3.9+.
Sign-in, session, CSRF and login-limit logic is adapted from an internal status board.
"""
import argparse
import base64
import binascii
import configparser
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import uuid
import warnings
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import ldap3
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn
from PIL import Image, ImageOps

HERE = os.path.dirname(os.path.abspath(__file__))

SESSION_ABSOLUTE = 8 * 3600       # seconds
SESSION_IDLE = 30 * 60
ADMIN_RECHECK = 60
LOGIN_MAX_FAILS = 3
LOGIN_WINDOW = 30 * 60
SNAPSHOT_TTL = 15
MACHINES_TTL = 60
IN_CHAIN = "1.2.840.113556.1.4.1941"
SEC_GROUP_FLAG = 0x80000000
UAC_DISABLED = 0x2
UAC_OID = "1.2.840.113556.1.4.803"
MAX_BODY = 64 * 1024
MAX_UPLOAD = 8 * 1024 * 1024
MAX_PIXELS = 24_000_000
THUMB_SIZE = 256
THUMB_MAX_BYTES = 128 * 1024
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
PNG_SIG = b"\x89PNG\r\n\x1a\n"

Image.MAX_IMAGE_PIXELS = MAX_PIXELS

clock = time.time      # tests replace this


# ----------------------------------------------------------------------------------------------------- config
class Config(object):
    def __init__(self, d):
        g = lambda s, k, default=None: d.get(s, {}).get(k, default)
        self.listen = g("server", "listen", "127.0.0.1")
        self.port = int(g("server", "port", "8790"))
        self.tls_cert = g("server", "tls_cert", "")
        self.tls_key = g("server", "tls_key", "")
        self.public_origin = g("server", "public_origin", "").rstrip("/").lower()
        self.trusted_proxy = g("server", "trusted_proxy", "")
        self.allow_insecure_http = str(g("server", "allow_insecure_http", "false")).lower() in ("1", "true", "yes")
        self.state_dir = g("server", "state_dir", "/var/lib/plank-admin")
        self.ldap_uri = g("ldap", "uri", "")
        self.ldap_ca = g("ldap", "ca_file", "")
        self.domain = g("ldap", "domain", "")
        self.base_dn = g("ldap", "base_dn", "")
        self.user_base_dn = g("ldap", "user_base_dn", "") or self.base_dn
        self.plank_ou_dn = g("ldap", "plank_ou_dn", "")
        self.hosts_group_dn = g("ldap", "hosts_group_dn", "")
        self.admin_group_dn = g("ldap", "admin_group_dn", "")
        self.bind_user = g("ldap", "bind_user", "")
        self.bind_credential = g("ldap", "bind_credential", "ad-bind")
        self.broker_socket = g("broker", "admin_socket", "")
        self.thumbs_dir = g("thumbnails", "directory", "")
        # read-only machines feed for the local sync service; off unless the section exists
        self.machines_enabled = "machines_feed" in d
        self.machines_token_credential = g("machines_feed", "machines_token_credential", "machines-token") or "machines-token"
        peers = g("machines_feed", "allowed_peers", "127.0.0.0/8, ::1/128") or "127.0.0.0/8, ::1/128"
        self.machines_allowed_peers = [ipaddress.ip_network(x.strip(), strict=False)
                                       for x in re.split(r"[,\s]+", peers) if x.strip()]
        for k in ("ldap_uri", "domain", "base_dn", "plank_ou_dn", "hosts_group_dn", "admin_group_dn", "bind_user"):
            if not getattr(self, k):
                raise ValueError("config: %s is required" % k)
        if not self.public_origin:
            raise ValueError("config: server.public_origin is required")
        ak, pk = dn_key(self.admin_group_dn), dn_key(self.plank_ou_dn)
        if ak[-len(pk):] == pk or ak[0][1].startswith("plank-"):
            raise ValueError("config: admin_group_dn must be outside OU=PLANK and not named PLANK-*")

    @property
    def db_path(self):
        return os.path.join(self.state_dir, "admin.db")


def load_config(path):
    cp = configparser.ConfigParser(interpolation=None)
    with open(path) as f:
        cp.read_file(f)
    return Config({s: dict(cp.items(s)) for s in cp.sections()})


def credential(name):
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    if not d:
        raise RuntimeError("CREDENTIALS_DIRECTORY is not set")
    with open(os.path.join(d, name), "rb") as f:
        return f.read().decode("utf-8").rstrip("\r\n")


# ----------------------------------------------------------------------------------------------------- helpers
def dn_key(dn):
    try:
        return tuple((a.lower(), v.lower()) for a, v, _ in parse_dn(dn))
    except Exception:
        return ((dn.lower(), ""),)


def utc():
    return datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(actor, op, result, **kw):
    rec = {"audit": "plank-admin", "ts": utc(), "actor": actor, "op": op, "result": result}
    rec.update(kw)
    sys.stdout.write(json.dumps(rec, sort_keys=True) + "\n")
    sys.stdout.flush()


class AppError(Exception):
    def __init__(self, status, msg):
        Exception.__init__(self, msg)
        self.status, self.msg = status, msg


class DirectoryError(Exception):
    """AD could not be asked."""


class Rejected(Exception):
    """A write that the strict checks refuse."""


def sval(v):
    if isinstance(v, (list, tuple)):
        v = v[0] if v else ""
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    return "" if v is None else str(v)


def lvals(v):
    if v is None:
        return []
    if not isinstance(v, (list, tuple)):
        v = [v]
    return [x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x) for x in v]


def guid_of(entry):
    raw = (entry.get("raw_attributes") or {}).get("objectGUID") or []
    if raw and isinstance(raw[0], bytes) and len(raw[0]) == 16:
        return str(uuid.UUID(bytes_le=raw[0]))
    v = (entry.get("attributes") or {}).get("objectGUID")
    if isinstance(v, (list, tuple)):
        v = v[0] if v else ""
    if isinstance(v, bytes) and len(v) == 16:
        return str(uuid.UUID(bytes_le=v))
    try:
        return str(uuid.UUID(sval(v).strip("{}")))
    except ValueError:
        return ""


def guid_filter(g):
    return "".join("\\%02x" % b for b in uuid.UUID(g).bytes_le)


def int_attr(attrs, k, default=0):
    try:
        return int(sval(attrs.get(k)) or default)
    except ValueError:
        return default


# ----------------------------------------------------------------------------------------------------- AD
class Directory(object):
    ENTRY_ATTRS = ["objectClass", "sAMAccountName", "displayName", "cn", "objectGUID", "userAccountControl",
                   "dNSHostName", "groupType"]

    def __init__(self, cfg, connect=None):
        self.cfg = cfg
        self._connect = connect or self._real_connect
        self.paged = True
        self.chain_mode = "oid"        # "walk" = client-side recursion (tests with the ldap3 mock)

    # -- connections
    def _server(self):
        tls = ldap3.Tls(ca_certs_file=self.cfg.ldap_ca, validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
        return ldap3.Server(self.cfg.ldap_uri, use_ssl=True, tls=tls, connect_timeout=5, get_info=ldap3.NONE)

    def _real_connect(self, user, password):
        if not os.path.isfile(self.cfg.ldap_ca):
            raise RuntimeError("Sign-in isn't set up yet (the AD certificate is missing).")
        conn = ldap3.Connection(self._server(), user=user, password=password, authentication=ldap3.SIMPLE,
                                receive_timeout=15, raise_exceptions=False)
        return conn

    def _service_conn(self):
        try:
            pw = credential(self.cfg.bind_credential)
        except (OSError, RuntimeError) as e:
            raise DirectoryError("service account password unavailable: %s" % e)
        try:
            conn = self._connect(self.cfg.bind_user, pw)
            if not conn.bound and not conn.bind():
                raise DirectoryError("AD bind failed for the service account")
            conn.raise_exceptions = True       # a failed search must be an error, never "no results"
            return conn
        except DirectoryError:
            raise
        except Exception as e:
            raise DirectoryError("AD unreachable: %s" % e)

    def login(self, user, password):
        """(sam, displayName) for a good AD password, else None.  RuntimeError when AD can't be asked."""
        if not password:                      # an empty password would be an anonymous bind that "succeeds"
            return None
        conn = self._connect("%s@%s" % (user, self.cfg.domain), password)
        try:
            if not conn.bound and not conn.bind():
                return None
            conn.search(self.cfg.base_dn, "(sAMAccountName=%s)" % escape_filter_chars(user),
                        attributes=["sAMAccountName", "displayName"], size_limit=1)
            if conn.entries:
                e = conn.entries[0]
                return str(e.sAMAccountName.value or user).lower(), str(e.displayName.value or user)
            return user.lower(), user
        finally:
            try:
                conn.unbind()
            except Exception:
                pass

    # -- search primitives
    def _search(self, conn, base, flt, attrs, scope=ldap3.SUBTREE, limit=0):
        out = []
        try:
            if self.paged and not limit:
                gen = conn.extend.standard.paged_search(base, flt, search_scope=scope, attributes=attrs,
                                                        paged_size=500, generator=True)
                res = list(gen)
            else:
                conn.search(base, flt, search_scope=scope, attributes=attrs, size_limit=limit)
                res = conn.response or []
        except ldap3.core.exceptions.LDAPNoSuchObjectResult:
            if scope == ldap3.BASE:
                return []
            raise DirectoryError("AD search base not found: %s" % base)
        except ldap3.core.exceptions.LDAPSizeLimitExceededResult:
            res = conn.response or []        # a capped search (people picker) returns what it has
        except ldap3.core.exceptions.LDAPException as e:
            raise DirectoryError("AD search failed: %s" % e)
        for r in res:
            if r.get("type") == "searchResEntry":
                out.append(r)
        return out

    def _chain_dns(self, conn, group_dn):
        seen, todo, found = set(), [group_dn], set()
        while todo:
            d = todo.pop()
            k = dn_key(d)
            if k in seen:
                continue
            seen.add(k)
            for r in self._search(conn, d, "(objectClass=*)", ["member", "objectClass"], ldap3.BASE):
                for m in lvals(r["attributes"].get("member")):
                    found.add(dn_key(m))
                    todo.append(m)
        return found

    def in_chain(self, conn, base, objfilter, group_dn, attrs):
        if self.chain_mode == "oid":
            return self._search(conn, base, "(&%s(memberOf:%s:=%s))" % (objfilter, IN_CHAIN, escape_filter_chars(group_dn)), attrs)
        dns = self._chain_dns(conn, group_dn)
        return [r for r in self._search(conn, base, objfilter, attrs) if dn_key(r["dn"]) in dns]

    # -- model
    @staticmethod
    def _kind(attrs):
        oc = {c.lower() for c in lvals(attrs.get("objectClass"))}
        if "computer" in oc:
            return "computer"
        if "group" in oc:
            return "group"
        if "user" in oc or "person" in oc:
            return "user"
        return "other"

    def _obj(self, r):
        a = r["attributes"]
        sam = sval(a.get("sAMAccountName"))
        return {"guid": guid_of(r), "dn": r["dn"], "type": self._kind(a), "sam": sam,
                "name": sval(a.get("displayName")) or sval(a.get("cn")) or sam,
                "disabled": bool(int_attr(a, "userAccountControl") & UAC_DISABLED)}

    def is_admin(self, sam):
        conn = self._service_conn()
        try:
            flt = "(sAMAccountName=%s)" % escape_filter_chars(sam)
            if self.chain_mode == "oid":      # the DC filters disabled accounts; the Python check below is the backstop
                flt = "(&%s(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" % flt
            r = self.in_chain(conn, self.cfg.user_base_dn, flt, self.cfg.admin_group_dn,
                              ["sAMAccountName", "userAccountControl"])
            return any(not (int_attr(x["attributes"], "userAccountControl") & UAC_DISABLED) for x in r)
        finally:
            conn.unbind()

    def inventory(self, conn):
        rows = self.in_chain(conn, self.cfg.base_dn, "(objectClass=computer)", self.cfg.hosts_group_dn,
                             ["sAMAccountName", "dNSHostName", "userAccountControl", "objectClass", "cn"])
        hosts = []
        for r in rows:
            a = r["attributes"]
            name = sval(a.get("sAMAccountName")).rstrip("$") or sval(a.get("cn"))
            hosts.append({"name": name, "dns": sval(a.get("dNSHostName")),
                          "disabled": bool(int_attr(a, "userAccountControl") & UAC_DISABLED)})
        hosts.sort(key=lambda h: h["name"].lower())
        return hosts

    def plank_groups(self, conn):
        rows = self._search(conn, self.cfg.plank_ou_dn, "(&(objectClass=group)(cn=PLANK-*))",
                            ["cn", "objectGUID", "member", "groupType", "objectClass"], ldap3.LEVEL)
        out = []
        for r in rows:
            a = r["attributes"]
            if not (int_attr(a, "groupType") & SEC_GROUP_FLAG):
                continue
            out.append({"dn": r["dn"], "guid": guid_of(r), "name": sval(a.get("cn")),
                        "members": lvals(a.get("member"))})
        return out

    def snapshot(self):
        conn = self._service_conn()
        try:
            hosts = self.inventory(conn)
            groups = self.plank_groups(conn)
            cache = {}

            def resolve(dn):
                k = dn_key(dn)
                if k not in cache:
                    rs = self._search(conn, dn, "(objectClass=*)", self.ENTRY_ATTRS, ldap3.BASE, limit=1)
                    if rs:
                        cache[k] = self._obj(rs[0])
                    else:
                        cache[k] = {"guid": "", "dn": dn, "type": "other", "sam": "", "name": dn.split(",")[0], "disabled": False}
                return cache[k]

            chains = {}

            def chain_users(dn):
                k = dn_key(dn)
                if k not in chains:
                    flt = "(&(objectClass=user)(!(objectClass=computer)))"
                    if self.chain_mode == "oid":      # the DC drops disabled accounts; the Python filter below is the backstop
                        flt = "(&(objectClass=user)(!(objectClass=computer))(!(userAccountControl:%s:=2)))" % UAC_OID
                    rs = self.in_chain(conn, self.cfg.user_base_dn, flt, dn, self.ENTRY_ATTRS)
                    chains[k] = [o for o in (self._obj(r) for r in rs) if not o["disabled"]]
                return chains[k]

            def build(g):
                members, eff, off = [], {}, []
                for dn in g["members"]:
                    o = dict(resolve(dn))
                    o.pop("dn", None)
                    if o["type"] == "user" and o["disabled"]:      # people who left: kept out of every list
                        off.append({"guid": o["guid"], "name": o["name"], "sam": o["sam"]})
                        continue
                    if o["type"] == "group":
                        users = chain_users(dn)
                        o["users"] = sorted(u["sam"].lower() for u in users)
                        o["count"] = len(users)
                        for u in users:
                            e = eff.setdefault(u["sam"].lower(), dict(u, direct=False, via=[]))
                            e["via"].append(o["name"])
                    elif o["type"] == "user":
                        e = eff.setdefault(o["sam"].lower(), dict(resolve(dn), direct=True, via=[]))
                        e["direct"] = True
                    members.append(o)
                for e in eff.values():
                    e.pop("dn", None)
                    e.pop("type", None)
                members.sort(key=lambda m: (m["type"], m["name"].lower()))
                off.sort(key=lambda m: m["name"].lower())
                return {"guid": g["guid"], "name": g["name"], "members": members, "disabled_members": off,
                        "effective": sorted(eff.values(), key=lambda e: e["sam"])}

            by_name = {g["name"].lower(): g for g in groups}
            allg = by_name.get("plank-allhosts")
            res_hosts = []
            for h in hosts:
                g = by_name.get("plank-" + h["name"].lower())
                hint = None
                if g is None and HOST_RE.match(h["name"]):
                    hint = ("New-ADGroup -Name 'PLANK-%s' -GroupScope Global -GroupCategory Security -Path '%s' "
                            "-Description 'PLANK access to %s'" % (h["name"], self.cfg.plank_ou_dn.replace("'", "''"), h["name"]))
                res_hosts.append(dict(h, group=build(g) if g else None, group_missing=g is None, ps_hint=hint,
                                      thumb_ok=bool(HOST_RE.match(h["name"]))))
            ag = build(allg) if allg else None
            return {"generated": clock(), "plank_ou": self.cfg.plank_ou_dn, "all_hosts": ag,
                    "all_hosts_missing": allg is None,
                    "broad": [m for m in (ag["members"] if ag else []) if m["type"] == "group"],
                    "hosts": res_hosts}
        finally:
            conn.unbind()

    def people(self, q):
        q = q.strip()
        if len(q) < 2:
            return []
        e = escape_filter_chars(q)
        off_clause = ("(!(&(objectClass=user)(userAccountControl:%s:=2)))" % UAC_OID) if self.chain_mode == "oid" else ""
        conn = self._service_conn()
        try:
            rows = self._search(conn, self.cfg.user_base_dn,
                                "(&(|(objectClass=user)(objectClass=group))(!(objectClass=computer))"
                                "(|(sAMAccountName=*%s*)(displayName=*%s*)(cn=*%s*))%s)" % (e, e, e, off_clause),
                                self.ENTRY_ATTRS, limit=25)
        finally:
            conn.unbind()
        plank = dn_key(self.cfg.plank_ou_dn)
        out = []
        for r in rows:
            if dn_key(r["dn"])[1:] == plank:        # PLANK-* groups are not nested into each other
                continue
            o = self._obj(r)
            if o["type"] in ("user", "group") and o["guid"] and not (o["type"] == "user" and o["disabled"]):
                o.pop("dn", None)
                out.append(o)
        out.sort(key=lambda o: o["name"].lower())
        return out

    def by_guid(self, conn, g, attrs=None):
        rs = self._search(conn, self.cfg.base_dn, "(objectGUID=%s)" % guid_filter(g),
                          attrs or (self.ENTRY_ATTRS + ["member"]), limit=2)
        return rs[0] if len(rs) == 1 else None

    def set_membership(self, group_guid, member_guid, op):
        """Returns {changed, group, member}.  Raises Rejected for anything the strict checks refuse."""
        conn = self._service_conn()
        try:
            names = {h["name"].lower() for h in self.inventory(conn)}
            gr = self.by_guid(conn, group_guid)
            if gr is None:
                raise Rejected("group not found")
            ga = gr["attributes"]
            cn = sval(ga.get("cn"))
            if "group" not in {c.lower() for c in lvals(ga.get("objectClass"))}:
                raise Rejected("target is not a group")
            if not (int_attr(ga, "groupType") & SEC_GROUP_FLAG):
                raise Rejected("target is not a security group")
            if dn_key(gr["dn"])[1:] != dn_key(self.cfg.plank_ou_dn) or not dn_key(gr["dn"])[0][0] == "cn":
                raise Rejected("group is not directly inside OU=PLANK")
            low = cn.lower()
            if low == "plank-hosts" or dn_key(gr["dn"]) == dn_key(self.cfg.hosts_group_dn):
                raise Rejected("PLANK-Hosts is the host inventory and cannot be changed here")
            if not (low == "plank-allhosts" or (low.startswith("plank-") and low[6:] in names)):
                raise Rejected("group is not PLANK-AllHosts or the group of an inventory host")
            mr = self.by_guid(conn, member_guid)
            if mr is None:
                raise Rejected("member not found")
            mo = self._obj(mr)
            moc = {c.lower() for c in lvals(mr["attributes"].get("objectClass"))}
            if mo["type"] == "user" and "user" not in moc:
                raise Rejected("member must be a user or a group")
            if mo["type"] not in ("user", "group"):
                raise Rejected("member must be a user or a group")
            if dn_key(mr["dn"])[1:] == dn_key(self.cfg.plank_ou_dn):
                raise Rejected("PLANK-* groups cannot be nested into each other")
            if dn_key(mr["dn"]) == dn_key(gr["dn"]):
                raise Rejected("a group cannot contain itself")
            if dn_key(mr["dn"]) == dn_key(self.cfg.hosts_group_dn):
                raise Rejected("PLANK-Hosts cannot be nested here")
            current = {dn_key(m) for m in lvals(ga.get("member"))}
            present = dn_key(mr["dn"]) in current
            info = {"group": cn, "member": mo["sam"] or mo["name"]}
            if (op == "add" and present) or (op == "remove" and not present):
                return dict(info, changed=False)
            change = ldap3.MODIFY_ADD if op == "add" else ldap3.MODIFY_DELETE
            try:
                ok = conn.modify(gr["dn"], {"member": [(change, [mr["dn"]])]})
                desc = (conn.result or {}).get("description", "")
            except ldap3.core.exceptions.LDAPException as e:
                desc = getattr(e, "description", "") or str(e)
                ok = False
            if not ok and desc not in ("entryAlreadyExists", "noSuchAttribute", "attributeOrValueExists"):
                raise DirectoryError("AD refused the change: %s" % desc)
            return dict(info, changed=ok)
        finally:
            conn.unbind()

    def inventory_names(self):
        conn = self._service_conn()
        try:
            return [h["name"] for h in self.inventory(conn)]
        finally:
            conn.unbind()


# ----------------------------------------------------------------------------------------------------- broker
class BrokerError(Exception):
    pass


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class Broker(object):
    def __init__(self, path, timeout=5):
        self.path, self.timeout = path, timeout

    def call(self, method, url, body=None):
        if not self.path:
            raise BrokerError("broker admin socket not configured")
        c = _UnixConn(self.path, self.timeout)
        try:
            data = b"" if body is None else json.dumps(body).encode()
            c.request(method, url, body=data if method == "POST" else None,
                      headers={"Content-Type": "application/json", "Accept": "application/json"})
            r = c.getresponse()
            raw = r.read(4 * 1024 * 1024)
            if r.status != 200:
                raise BrokerError("broker answered %d" % r.status)
            return json.loads(raw or b"{}")
        except BrokerError:
            raise
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise BrokerError("broker unreachable: %s" % e)
        finally:
            c.close()

    def status(self):
        return self.call("GET", "/v1/admin/status")

    def user(self, sam):
        return self.call("GET", "/v1/admin/users/" + quote(sam, safe=""))

    def refresh(self):
        return self.call("POST", "/v1/admin/refresh", {})


# ----------------------------------------------------------------------------------------------------- thumbnails
class ImageRejected(Exception):
    pass


def _encode_png(img):
    for colours in (0, 256, 64):
        im = img
        if colours:
            im = img.quantize(colours, method=Image.Quantize.FASTOCTREE if img.mode == "RGBA" else Image.Quantize.MEDIANCUT)
        buf = io.BytesIO()
        im.save(buf, "PNG", optimize=True)
        if buf.tell() <= THUMB_MAX_BYTES:
            return buf.getvalue()
    raise ImageRejected("image does not compress under 128 KiB")


def process_image(data):
    """PNG/JPEG bytes in, a clean 256x256 PNG (no metadata, <=128 KiB) out.  Raises ImageRejected."""
    if len(data) > MAX_UPLOAD:
        raise ImageRejected("image larger than 8 MB")
    if data[:8] == PNG_SIG:
        fmt = "PNG"
    elif data[:3] == b"\xff\xd8\xff":
        fmt = "JPEG"
    else:
        raise ImageRejected("only PNG or JPEG images are accepted")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(data), formats=[fmt])
            w, h = img.size
            if w < 1 or h < 1 or w * h > MAX_PIXELS:
                raise ImageRejected("image dimensions too large")
            img.load()
            img = ImageOps.exif_transpose(img)
            img = img.convert("RGBA")
    except ImageRejected:
        raise
    except Exception as e:           # DecompressionBomb*, truncated, malformed, ...
        raise ImageRejected("cannot decode image (%s)" % type(e).__name__)
    img = ImageOps.fit(img, (THUMB_SIZE, THUMB_SIZE), Image.Resampling.LANCZOS)
    if img.getchannel("A").getextrema()[0] == 255:
        img = img.convert("RGB")
    clean = Image.frombytes(img.mode, img.size, img.tobytes())     # fresh object: no info, no ICC, no EXIF
    return _encode_png(clean)


class Thumbs(object):
    def __init__(self, directory):
        self.dir = directory

    def path(self, host):
        if not HOST_RE.match(host or ""):
            raise ImageRejected("invalid host name")
        return os.path.join(self.dir, host.lower() + ".png")

    def put(self, host, png):
        p = self.path(host)
        tmp = os.path.join(self.dir, ".tmp-%s" % secrets.token_hex(8))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(png)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def delete(self, host):
        try:
            os.unlink(self.path(host))
            return True
        except FileNotFoundError:
            return False

    def get(self, host):
        try:
            with open(self.path(host), "rb") as f:
                return f.read()
        except (FileNotFoundError, ImageRejected):
            return None

    def mtime(self, host):
        try:
            return int(os.stat(self.path(host)).st_mtime)
        except (OSError, ImageRejected):
            return 0


# ----------------------------------------------------------------------------------------------------- app
class App(object):
    def __init__(self, cfg, directory=None, broker=None):
        self.cfg = cfg
        self.dir = directory or Directory(cfg)
        self.broker = broker or Broker(cfg.broker_socket)
        self.thumbs = Thumbs(cfg.thumbs_dir) if cfg.thumbs_dir else None
        self.lock = threading.Lock()
        self.fails = {}
        self._snap = None
        self._machines = None
        self.machines_token = self._load_machines_token()
        self.init_db()

    def _load_machines_token(self):
        if not self.cfg.machines_enabled:
            return None
        try:
            tok = credential(self.cfg.machines_token_credential)
        except (OSError, RuntimeError, UnicodeDecodeError) as e:
            print("machines feed disabled: credential %r unreadable (%s)" % (self.cfg.machines_token_credential, type(e).__name__),
                  file=sys.stderr, flush=True)
            return None
        return tok.encode("utf-8") if tok else None

    # sessions -----------------------------------------------------------------------------------------
    def db(self):
        con = sqlite3.connect(self.cfg.db_path, timeout=10)
        con.row_factory = sqlite3.Row
        return con

    def init_db(self):
        os.makedirs(self.cfg.state_dir, exist_ok=True)
        with self.lock:
            con = self.db()
            con.execute("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, "
                        "name TEXT NOT NULL, csrf TEXT NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL, "
                        "checked REAL NOT NULL)")
            con.execute("DELETE FROM sessions WHERE created < ?", (clock() - SESSION_ABSOLUTE,))
            con.commit()
            con.close()
            os.chmod(self.cfg.db_path, 0o600)

    @staticmethod
    def th(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def create_session(self, user, name):
        token, csrf, t = secrets.token_urlsafe(32), secrets.token_urlsafe(32), clock()
        with self.lock:
            con = self.db()
            con.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?)", (self.th(token), user, name, csrf, t, t, t))
            con.commit()
            con.close()
        return token

    def drop_session(self, token):
        with self.lock:
            con = self.db()
            con.execute("DELETE FROM sessions WHERE token_hash=?", (self.th(token),))
            con.commit()
            con.close()

    def get_session(self, token, touch=True):
        """Session dict, or None when missing/expired/no longer an admin.  AppError 503 if AD can't confirm."""
        if not token:
            return None
        h, now = self.th(token), clock()
        with self.lock:
            con = self.db()
            r = con.execute("SELECT * FROM sessions WHERE token_hash=?", (h,)).fetchone()
            con.close()
        if not r:
            return None
        if now - r["created"] > SESSION_ABSOLUTE or now - r["last_seen"] > SESSION_IDLE:
            self.drop_session(token)
            return None
        checked = r["checked"]
        if now - checked >= ADMIN_RECHECK:
            try:
                ok = self.dir.is_admin(r["user"])
            except DirectoryError:
                raise AppError(503, "Can't confirm your admin rights right now (AD unreachable). Try again.")
            if not ok:
                self.drop_session(token)
                audit(r["user"], "session", "revoked: no longer in the admin group")
                return None
            checked = now
        with self.lock:
            con = self.db()
            con.execute("UPDATE sessions SET last_seen=?, checked=? WHERE token_hash=?",
                        (now if touch else r["last_seen"], checked, h))
            con.commit()
            con.close()
        return {"user": r["user"], "name": r["name"], "csrf": r["csrf"], "token": token}

    # login limit --------------------------------------------------------------------------------------
    def login_allowed(self, user):
        t = clock()
        with self.lock:
            self.fails[user] = [x for x in self.fails.get(user, []) if t - x < LOGIN_WINDOW]
            return len(self.fails[user]) < LOGIN_MAX_FAILS

    def login_failed(self, user):
        with self.lock:
            self.fails.setdefault(user, []).append(clock())

    # directory cache ----------------------------------------------------------------------------------
    def snapshot(self):
        with self.lock:
            if self._snap and clock() - self._snap[0] < SNAPSHOT_TTL:
                return self._snap[1]
        data = self.dir.snapshot()
        with self.lock:
            self._snap = (clock(), data)
        return data

    def invalidate(self):
        with self.lock:
            self._snap = None
            self._machines = None

    def machines(self):
        """Per-host online / connected users / users assigned through PLANK-<HOST> only (not PLANK-AllHosts)."""
        with self.lock:
            if self._machines and clock() - self._machines[0] < MACHINES_TTL:
                return self._machines[1]
        try:
            st = self.broker.status()
        except BrokerError:
            raise AppError(503, "broker unavailable")
        snap = self.snapshot()          # may raise DirectoryError (mapped to 503 by dispatch)
        ad = {h["name"].lower(): h for h in snap["hosts"]}
        hosts = []
        for h in st.get("hosts") or []:
            name = str(h.get("name") or h.get("id") or "").lower()
            if not name:
                continue
            g = (ad.get(name) or {}).get("group")
            busy = h.get("busy")
            hosts.append({
                "name": name,
                "online": bool(h.get("online")),
                "busy": busy if isinstance(busy, bool) else None,
                "connected_users": sorted({str(u).lower() for u in (h.get("connected_users") or [])}),
                "assigned_users": sorted({e["sam"].lower() for e in g["effective"] if e.get("sam")}) if g else None,
                "assigned_groups": sorted({(m["sam"] or m["name"]).lower() for m in g["members"] if m["type"] == "group"}) if g else None,
                "all_hosts_users_excluded": True})
        hosts.sort(key=lambda x: x["name"])
        data = {"generated_unix": int(clock()), "hosts": hosts}
        with self.lock:
            self._machines = (clock(), data)
        return data

    def broker_status(self):
        try:
            return dict(self.broker.status(), ok=True)
        except BrokerError as e:
            return {"ok": False, "error": str(e)}


# ----------------------------------------------------------------------------------------------------- http
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "application/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
       "object-src 'none'")
COOKIE = "plank_admin_session"


class Handler(BaseHTTPRequestHandler):
    server_version = "plank-admin"
    sys_version = ""
    timeout = 30

    def log_message(self, fmt, *args):
        pass

    @property
    def app(self):
        return self.server.app

    # plumbing
    def send_json(self, obj, status=200, headers=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.common_headers()
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def common_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Strict-Transport-Security", "max-age=31536000")

    def peer_trusted(self):
        tp = self.app.cfg.trusted_proxy
        return bool(tp) and self.client_address[0] == tp

    def https(self):
        if self.server.tls:
            return True
        return self.peer_trusted() and self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def client_ip(self):
        if self.peer_trusted() and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[-1].strip()    # appended by the trusted proxy
        return self.client_address[0]

    def token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    def machines_feed(self):
        """GET /api/v1/machines: bearer token, loopback peers only, never through the reverse proxy."""
        app = self.app
        if app.machines_token is None:
            raise AppError(404, "not found")
        h = self.headers
        peer = self.client_address[0]
        if (h.get("X-Forwarded-For") or h.get("Forwarded") or h.get("X-Real-IP") or self.peer_trusted()
                or not self.peer_allowed(peer)):
            raise AppError(403, "forbidden")
        m = re.match(r"^Bearer ([^\s]+)$", h.get("Authorization") or "")
        tok = m.group(1).encode("utf-8", "surrogateescape") if m else b""
        if not hmac.compare_digest(tok, app.machines_token):
            raise AppError(401, "unauthorized")
        return self.send_json(app.machines())

    def peer_allowed(self, peer):
        try:
            ip = ipaddress.ip_address(peer.split("%")[0])
            if getattr(ip, "ipv4_mapped", None):
                ip = ip.ipv4_mapped
        except ValueError:
            return False
        return any(ip in n for n in self.app.cfg.machines_allowed_peers if n.version == ip.version)

    def csrf_origin_ok(self):
        origin = (self.headers.get("Origin") or "").rstrip("/").lower()
        if origin:
            return origin == self.app.cfg.public_origin
        return (self.headers.get("Sec-Fetch-Site") or "").lower() == "same-origin"

    def read_json(self, limit=MAX_BODY):
        v = (self.headers.get("Content-Length") or "").strip()
        if not re.match(r"^[0-9]{1,15}$", v):
            raise AppError(411, "Content-Length required")
        n = int(v)
        if n > limit:
            raise AppError(413, "request too large")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            raise AppError(415, "send JSON (Content-Type: application/json)")
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise AppError(400, "invalid JSON")
        if not isinstance(b, dict):
            raise AppError(400, "expected a JSON object")
        return b

    # dispatch
    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PUT(self):
        self.send_json({"error": "method not allowed"}, 405)

    do_DELETE = do_PATCH = do_PUT

    def dispatch(self, method):
        try:
            self.route(method)
        except AppError as e:
            self.close_connection = True
            self.send_json({"error": e.msg}, e.status)
        except DirectoryError as e:
            print("directory error: %s" % e, file=sys.stderr, flush=True)
            self.close_connection = True
            self.send_json({"error": "The directory (AD) could not be reached. Try again in a minute."}, 503)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            print("internal error: %r" % e, file=sys.stderr, flush=True)
            self.close_connection = True
            self.send_json({"error": "internal error"}, 500)

    def route(self, method):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)
        if method == "GET" and path in STATIC:
            fn, ctype = STATIC[path]
            with open(os.path.join(HERE, fn), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.common_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if method == "GET" and path == "/health":
            return self.send_json({"ok": True})
        if method == "GET" and path == "/api/v1/machines":
            return self.machines_feed()
        if not path.startswith("/api/") and not path.startswith("/thumb/"):
            raise AppError(404, "not found")

        if method == "POST":
            # CSRF layers 1-2 apply to every POST, including login.
            if not self.csrf_origin_ok():
                raise AppError(403, "This request did not come from the page itself, so it was blocked.")
            if self.headers.get("X-PLANK-Admin") != "1":
                raise AppError(403, "Missing X-PLANK-Admin header.")
        if path == "/api/login" and method == "POST":
            return self.login(self.read_json())

        # background polls send X-PLANK-Poll: they must not keep an unattended tab signed in
        sess = self.app.get_session(self.token(), touch=not (method == "GET" and self.headers.get("X-PLANK-Poll") == "1"))
        if path == "/api/me" and method == "GET":
            return self.send_json({"user": {"user": sess["user"], "name": sess["name"]} if sess else None,
                                   "csrf": sess["csrf"] if sess else None})
        if not sess:
            raise AppError(401, "Sign in first.")
        if method == "POST":
            tok = (self.headers.get("X-CSRF-Token") or "").encode("utf-8", "surrogateescape")
            if not tok or not hmac.compare_digest(tok, sess["csrf"].encode()):
                raise AppError(403, "Missing or wrong CSRF token. Reload the page.")

        app = self.app
        if method == "GET":
            if path == "/api/state":
                snap = app.snapshot()
                hosts = [dict(h, thumb=app.thumbs.mtime(h["name"]) if app.thumbs and h["thumb_ok"] else 0)
                         for h in snap["hosts"]]
                return self.send_json({"directory": dict(snap, hosts=hosts), "broker": app.broker_status(),
                                       "thumbs": bool(app.thumbs)})
            if path == "/api/people":
                return self.send_json({"people": app.dir.people((query.get("q") or [""])[0][:64])})
            m = re.match(r"^/api/verify/([A-Za-z0-9._-]{1,64})$", path)
            if m:
                try:
                    return self.send_json(app.broker.user(m.group(1)))
                except BrokerError as e:
                    raise AppError(502, str(e))
            m = re.match(r"^/thumb/([A-Za-z0-9_-]{1,63})\.png$", path)
            if m and app.thumbs:
                png = app.thumbs.get(m.group(1))
                if png is None:
                    raise AppError(404, "no thumbnail")
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.common_headers()
                self.send_header("Content-Length", str(len(png)))
                self.end_headers()
                self.wfile.write(png)
                return
            raise AppError(404, "not found")

        # POST
        if path == "/api/logout":
            app.drop_session(sess["token"])
            audit(sess["user"], "logout", "ok", ip=self.client_ip())
            return self.send_json({"ok": True}, headers={
                "Set-Cookie": "%s=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" % COOKIE})
        if path == "/api/membership":
            return self.membership(sess, self.read_json())
        if path == "/api/thumbnail":
            return self.thumbnail(sess, self.read_json(limit=MAX_UPLOAD * 4 // 3 + 4096))
        if path == "/api/refresh":
            app.invalidate()
            try:
                app.broker.refresh()
                ok = True
            except BrokerError:
                ok = False
            audit(sess["user"], "refresh", "ok", broker=ok)
            return self.send_json({"ok": True, "broker_refreshed": ok})
        raise AppError(404, "not found")

    # handlers
    def login(self, b):
        app = self.app
        if not self.https() and not app.cfg.allow_insecure_http:
            raise AppError(403, "Sign in on the https:// address so your password is encrypted.")
        user = str(b.get("username") or "").strip().lower().split("\\")[-1].split("@")[0]
        password = str(b.get("password") or "")
        if not user or not password:
            raise AppError(400, "Enter your studio username and password.")
        if not USER_RE.match(user):
            raise AppError(400, "That username has characters that are not allowed.")
        if not app.login_allowed(user):
            audit(user, "login", "blocked: too many failures", ip=self.client_ip())
            raise AppError(429, "Too many tries. Wait 30 minutes so the studio account isn't locked.")
        try:
            who = app.dir.login(user, password)
        except RuntimeError as e:
            raise AppError(503, str(e))
        except Exception as e:
            print("ldap login error: %r" % e, file=sys.stderr, flush=True)
            raise AppError(503, "Couldn't reach the studio login server. Try again in a minute.")
        if not who:
            app.login_failed(user)
            audit(user, "login", "failed: bad credentials", ip=self.client_ip())
            raise AppError(401, "That username and password didn't work.")
        if not app.dir.is_admin(who[0]):
            audit(who[0], "login", "refused: not in the admin group", ip=self.client_ip())
            raise AppError(403, "This account is not allowed to administer PLANK.")
        token = app.create_session(who[0], who[1])
        audit(who[0], "login", "ok", ip=self.client_ip())
        self.send_json({"user": {"user": who[0], "name": who[1]}}, headers={
            "Set-Cookie": "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict"
                          % (COOKIE, token, SESSION_ABSOLUTE)})

    def membership(self, sess, b):
        app = self.app
        op = b.get("op")
        gg, mg = str(b.get("group_guid") or ""), str(b.get("member_guid") or "")
        if op not in ("add", "remove"):
            raise AppError(400, "op must be add or remove")
        try:
            uuid.UUID(gg)
            uuid.UUID(mg)
        except ValueError:
            raise AppError(400, "group_guid and member_guid must be GUIDs")
        try:
            res = app.dir.set_membership(str(uuid.UUID(gg)), str(uuid.UUID(mg)), op)
        except Rejected as e:
            audit(sess["user"], op, "rejected: %s" % e, group=gg, member=mg, ip=self.client_ip())
            raise AppError(403, "Not allowed: %s." % e)
        except DirectoryError as e:
            audit(sess["user"], op, "refused: %s" % e, group=gg, member=mg, ip=self.client_ip())
            raise
        app.invalidate()
        refreshed = False
        try:
            app.broker.refresh()
            refreshed = True
        except BrokerError:
            pass
        audit(sess["user"], op, "changed" if res["changed"] else "no-op", group=res["group"], member=res["member"],
              ip=self.client_ip())
        self.send_json({"ok": True, "changed": res["changed"], "broker_refreshed": refreshed})

    def thumbnail(self, sess, b):
        app = self.app
        if not app.thumbs:
            raise AppError(404, "thumbnails are not configured")
        host, op = str(b.get("host") or ""), b.get("op")
        if op not in ("set", "delete"):
            raise AppError(400, "op must be set or delete")
        if not HOST_RE.match(host) or host.lower() not in {n.lower() for n in app.dir.inventory_names()}:
            raise AppError(404, "unknown host")
        if op == "delete":
            gone = app.thumbs.delete(host)
            audit(sess["user"], "thumb-delete", "removed" if gone else "no-op", host=host, ip=self.client_ip())
            return self.send_json({"ok": True})
        try:
            raw = base64.b64decode(str(b.get("image_b64") or ""), validate=True)
        except (binascii.Error, ValueError):
            raise AppError(400, "image_b64 is not valid base64")
        try:
            png = process_image(raw)
        except ImageRejected as e:
            audit(sess["user"], "thumb-set", "rejected: %s" % e, host=host, ip=self.client_ip())
            raise AppError(422, str(e))
        app.thumbs.put(host, png)
        audit(sess["user"], "thumb-set", "ok", host=host, bytes=len(png), ip=self.client_ip())
        self.send_json({"ok": True, "bytes": len(png)})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(cfg, app=None, host=None, port=None):
    app = app or App(cfg)
    srv = Server((host if host is not None else cfg.listen, cfg.port if port is None else port), Handler)
    srv.app = app
    srv.tls = False
    if cfg.tls_cert:
        key = cfg.tls_key
        if key.startswith("credential:"):
            key = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", ""), key.split(":", 1)[1])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg.tls_cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        srv.tls = True
    elif not cfg.allow_insecure_http:
        raise ValueError("config: tls_cert is required unless allow_insecure_http = true")
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description="PLANK admin web service")
    ap.add_argument("--config", default=os.environ.get("PLANK_ADMIN_CONFIG", "/etc/plank-admin/config.ini"))
    cfg = load_config(ap.parse_args(argv).config)
    srv = make_server(cfg)
    print("plank-admin listening on %s:%d (tls=%s)" % (cfg.listen, srv.server_address[1], srv.tls), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
