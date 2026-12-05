# plank-admin

Small web service for managing who may reach which PLANK host. Admins sign in with their AD account, then tick users
(or groups) onto the per-host AD groups `PLANK-<HOST>` and `PLANK-AllHosts` in OU=PLANK, see which hosts are online and
who is connected (from the broker's admin socket), and set a 256x256 thumbnail per host.

It goes with the Active Directory access broker in [skulleyfx/fernweh](https://github.com/skulleyfx/fernweh)
(branch `skulleyfx/broker-admin`); see [FORK.md](https://github.com/skulleyfx/plank/blob/windows/FORK.md) for the whole set.
Python 3.9+, stdlib `http.server` + `ldap3` + `Pillow`.

## Screenshots (example data)

![Hosts](docs/hosts.png)

![Users x workstations](docs/users-x-workstations.png)

![Per user](docs/per-user.png)

## Files
- `server.py` - the service (config, AD, broker client, thumbnails, sessions, CSRF, HTTP).
- `index.html`, `app.js`, `app.css` - the single-page UI. Three files, no external CDNs, because the CSP is
  `default-src 'self'` (no inline script or style).
- `plank-admin.service` - systemd unit (User=plank-admin, LoadCredential for the bind password and TLS key, ProtectSystem=strict).
- `config.example.ini` - every site value (LDAP URI, CA, DNs, socket, thumbnails dir, listen address, trusted proxy). Example values only.
- `requirements.txt` (pinned), `requirements-dev.txt` (adds pytest), `tests/test_plank_admin.py`.

## Behaviour in short
- Sign-in: simple bind `user@domain` over LDAPS with CA check, then membership of the admin group (IN_CHAIN) checked with
  the service account. Re-checked every 60 s per session. 3 failures per user per 30 min, then 429.
- Sessions: random token, only its sha256 is stored (sqlite `state_dir/admin.db`); cookie `plank_admin_session`
  HttpOnly, Secure, SameSite=Strict; 8 h absolute, 30 min idle.
- CSRF on every POST: Origin must equal `public_origin` (or `Sec-Fetch-Site: same-origin` when there is no Origin),
  header `X-PLANK-Admin: 1`, and the per-session token from `GET /api/me` in `X-CSRF-Token`. JSON bodies only.
  Responses: CSP `default-src 'self'`, `frame-ancestors 'none'`, `Cache-Control: no-store`.
- Writes (`POST /api/membership {group_guid, member_guid, op}`): group and member are re-resolved by GUID in AD; the group
  must be a security group directly inside OU=PLANK named `PLANK-AllHosts` or `PLANK-<host in the PLANK-Hosts inventory>`
  (never `PLANK-Hosts`); the member must be a user or a group. Only the `member` attribute is changed. Add/remove are
  idempotent. The broker cache is refreshed after each write. Every write is one JSON audit line on stdout.
- Thumbnails (`POST /api/thumbnail {host, op:set|delete, image_b64}`): PNG/JPEG up to 8 MB, pixel cap, re-encoded to a
  metadata-free 256x256 PNG of at most 128 KiB, written atomically to `<thumbs>/<host-lower>.png` (0640).
- The admin group DN must sit outside OU=PLANK and not be named `PLANK-*` (config refuses it otherwise).
- AD service account password: `$CREDENTIALS_DIRECTORY/<bind_credential>` (default `ad-bind`).

## API
`GET /api/me`, `GET /api/state` (directory + broker status), `GET /api/people?q=`, `GET /api/verify/<sam>`,
`GET /thumb/<host>.png`, `POST /api/login|logout|membership|thumbnail|refresh`.
`GET /api/v1/machines` (read-only feed for the local sync service, see below).

### Machines feed
`GET /api/v1/machines` with `Authorization: Bearer <token>`. Off (404) unless config has a `[machines_feed]` section and
the token credential (`$CREDENTIALS_DIRECTORY/<machines_token_credential>`, default `machines-token`) is readable and
non-empty; add `LoadCredential=machines-token:/etc/plank-admin/machines-token` to the unit when enabling. Token compare is
constant-time and the token is never logged. Not for the reverse proxy: 403 when the request has `X-Forwarded-For`,
`Forwarded` or `X-Real-IP`, comes from `trusted_proxy`, or the peer is outside `allowed_peers` (default loopback). No
session, no cookie, no CSRF. Result cached 60 s; broker or AD down gives 503 `{"error": ...}`. Response:

    {"generated_unix": 1800000000, "hosts": [{"name": "ws01", "online": true, "busy": false,
      "connected_users": ["alice"], "assigned_users": ["alice"], "assigned_groups": ["ops"],
      "all_hosts_users_excluded": true}]}

`assigned_users` = enabled users in `PLANK-<HOST>` (nested groups followed), lower-case, never `PLANK-AllHosts`.
Hosts come from the broker status; a host with no `PLANK-<HOST>` AD group gets `"assigned_users": null` and
`"assigned_groups": null` (a group with nobody in it gives `[]`).

### Enable the feed
1. Create the token file (root-owned, random, e.g. `openssl rand -hex 32 > /etc/plank-admin/machines-token`, mode 0600) and give the same value to the sync service.
2. In `plank-admin.service`, next to the other credentials, add:

        LoadCredential=machines-token:/etc/plank-admin/machines-token

3. In `/etc/plank-admin/config.ini` add:

        [machines_feed]
        machines_token_credential = machines-token
        allowed_peers = 127.0.0.0/8, ::1/128

4. `systemctl daemon-reload && systemctl restart plank-admin`. Check with `curl -k -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8790/api/v1/machines` on the VM.

Broker admin socket (HTTP over AF_UNIX): `GET /v1/admin/status`, `GET /v1/admin/users/{sam}`, `POST /v1/admin/refresh`.

## Run locally (no AD needed for the tests)
    python3 -m venv venv && venv/bin/pip install -r requirements-dev.txt
    venv/bin/python -m pytest -q tests

Real run (deploy is a separate step, needs root and the AD delegation from the design):

    mkdir -p /etc/plank-admin && cp config.example.ini /etc/plank-admin/config.ini   # edit the real values
    CREDENTIALS_DIRECTORY=/path/with/ad-bind-and-tls-key venv/bin/python server.py --config /etc/plank-admin/config.ini

With systemd the unit does the credential handling. `allow_insecure_http = true` exists for tests only.

## Tests
`tests/test_plank_admin.py` uses the ldap3 `MOCK_SYNC` strategy and a fake AF_UNIX broker. The mock cannot evaluate the
AD `memberOf:1.2.840.113556.1.4.1941:=` rule, so tests set `Directory.chain_mode = "walk"` (client-side recursion over
`member`) and `paged = False`; production uses the real matching rule and paged searches. That production path is
therefore not exercised by the tests and needs the live check against the DC.
Covered: non-admin refused, every CSRF failure path, crafted writes (group outside the OU, PLANK-Hosts, Domain Admins,
non-inventory host, distribution group), idempotent add/remove, idle/absolute/60 s-recheck expiry, login limit, image
bomb, SVG/GIF/other, polyglot trailers and EXIF stripping.

## License

GPL-3.0, the same as the Fernweh broker it works with. See `LICENSE`.
