"use strict";
// PLANK admin single-page UI. All text from AD is inserted with textContent (never innerHTML).
(function () {
  var csrf = null, me = null, state = null, view = "hosts", pickUser = "", timer = null;
  var $ = function (id) { return document.getElementById(id); };

  function h(tag, attrs) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "class") e.className = attrs[k];
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] !== false && attrs[k] != null) e.setAttribute(k, attrs[k]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      e.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    }
    return e;
  }

  function api(method, path, body, poll) {
    var o = { method: method, headers: { "Accept": "application/json" }, credentials: "same-origin" };
    if (poll) o.headers["X-PLANK-Poll"] = "1";   // not user activity: the server does not reset the idle timer
    if (method === "POST") {
      o.headers["Content-Type"] = "application/json";
      o.headers["X-PLANK-Admin"] = "1";
      if (csrf) o.headers["X-CSRF-Token"] = csrf;
      o.body = JSON.stringify(body || {});
    }
    return fetch(path, o).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401 && me) { me = null; csrf = null; render(); }
        if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
        return j;
      });
    });
  }

  function toast(msg, bad) {
    var t = $("health");
    t.textContent = msg; t.className = bad ? "err" : "ok";
    setTimeout(function () { if (t.textContent === msg) { t.textContent = ""; healthLine(); } }, 6000);
  }

  function healthLine() {
    var t = $("health");
    if (!state) { t.textContent = ""; return; }
    t.className = "";
    t.textContent = "AD bind OK  |  broker " + (state.broker.ok ? "OK" : "unreachable");
    t.className = state.broker.ok ? "ok" : "err";
  }

  function uiBusy() {
    if (!$("modal").hidden) return true;
    var ins = document.querySelectorAll(".pick input");
    for (var i = 0; i < ins.length; i++) if (ins[i].value || ins[i] === document.activeElement) return true;
    var all = document.querySelector(".panel.all .pick");
    return !!(all && !all.hidden);
  }
  function load(poll) {
    if (poll === true && uiBusy()) return Promise.resolve();   // do not collapse an open picker or dialog
    return api("GET", "/api/state", null, poll === true).then(function (s) { state = s; render(); }).catch(function (e) {
      if (e.status !== 401) { $("health").textContent = e.message; $("health").className = "err"; }
    });
  }

  function boot() {
    api("GET", "/api/me").then(function (j) {
      me = j.user; csrf = j.csrf;
      if (me) return load();
      render();
    });
    $("logout").addEventListener("click", function () {
      api("POST", "/api/logout").then(function () { me = null; csrf = null; state = null; render(); });
    });
    $("refresh").addEventListener("click", function () {
      api("POST", "/api/refresh").then(load);
    });
    timer = setInterval(function () { if (me && !document.hidden) load(true); }, 30000);
  }

  // ------------------------------------------------------------------------------ helpers
  function hostStatus(name) {
    var hs = (state.broker.hosts || []);
    for (var i = 0; i < hs.length; i++) if ((hs[i].name || hs[i].id || "").toLowerCase() === name.toLowerCase()) return hs[i];
    return null;
  }
  function hasSam(g, sam) {
    if (!g) return null;
    for (var i = 0; i < g.effective.length; i++) if (g.effective[i].sam === sam) return g.effective[i];
    return null;
  }
  function membership(group, member, op) {
    return api("POST", "/api/membership", { group_guid: group, member_guid: member, op: op }).then(function (r) {
      toast(r.changed ? "Saved" : "Already up to date");
      return load();
    }).catch(function (e) { toast(e.message, true); });
  }

  function modal(content, closeLabel) {
    var m = $("modal");
    m.textContent = "";
    var box = h("div", { role: "dialog", "aria-modal": "true" }, content, h("p", {}, h("button", { onclick: closeModal }, closeLabel || "Close")));
    m.appendChild(box); m.hidden = false;
  }
  function closeModal() { $("modal").hidden = true; $("modal").textContent = ""; }

  function picker(onPick) {
    var res = h("div", { class: "res", hidden: true });
    var last = 0;
    var inp = h("input", { placeholder: "Add person or group...", oninput: function () {
      var q = inp.value, n = ++last;
      if (q.trim().length < 2) { res.hidden = true; return; }
      api("GET", "/api/people?q=" + encodeURIComponent(q)).then(function (j) {
        if (n !== last) return;
        res.textContent = "";
        j.people.forEach(function (p) {
          res.appendChild(h("div", { onclick: function () { res.hidden = true; inp.value = ""; onPick(p); } },
            (p.type === "group" ? "Group: " : "") + p.name + " (" + p.sam + ")" + (p.disabled ? " disabled" : "")));
        });
        res.hidden = !j.people.length;
      }).catch(function () {});
    } });
    return h("div", { class: "pick" }, inp, res);
  }

  function chips(g) {
    var out = h("div", { class: "chips" });
    g.members.forEach(function (m) {
      out.appendChild(h("span", { class: "chip" + (m.disabled ? " dis" : "") },
        (m.type === "group" ? "[group] " : "") + m.name + (m.type === "group" ? " (" + m.count + ")" : ""),
        h("button", { title: "Remove", onclick: function () { removeMember(g, m); } }, "x")));
    });
    g.effective.forEach(function (e) {
      if (e.direct) return;
      out.appendChild(h("span", { class: "chip via", title: "locked: comes from a nested group" },
        "✓ " + e.name + " via " + e.via.join(", ")));
    });
    return out;
  }

  // Disabled accounts (people who left) are hidden from every list; this muted line lets the owner clean AD up.
  function disabledLine(g) {
    var off = (g && g.disabled_members) || [];
    if (!off.length) return null;
    var det = h("details", { class: "details offboard" },
      h("summary", {}, plural(off.length, "disabled account", "disabled accounts") + " still in this group"));
    off.forEach(function (m) {
      var btn = h("button", { "aria-label": "Remove " + (m.name || m.sam) + " from this group", onclick: function () {
        if (!confirm("Remove the disabled account " + (m.name || m.sam) + " from this group?")) return;
        btn.disabled = true;
        membership(g.guid, m.guid, "remove").then(function () { btn.disabled = false; });
      } }, "Remove");
      det.appendChild(h("div", { class: "offrow" }, h("span", {}, (m.name || m.sam) + (m.sam && m.name !== m.sam ? " (" + m.sam + ")" : "")), btn));
    });
    return h("div", { class: "mut offnote" }, det);
  }

  function removeMember(g, m) {
    var isAll = state.directory.all_hosts && g.guid === state.directory.all_hosts.guid;
    if (isAll) return removeFromAll(g, m);
    if (!confirm("Remove " + m.name + " from " + g.name + "?")) return;
    return membership(g.guid, m.guid, "remove");
  }

  // ---- "who can reach every workstation" helpers (plain language; AD names only inside Details)
  function memberLabel(m) {
    if (m.type === "group") return m.name + " · " + m.count + (m.count === 1 ? " person" : " people");
    return m.name || m.sam;
  }
  function memberUsers(m) { return m.type === "group" ? (m.users || []) : [String(m.sam || "").toLowerCase()]; }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

  // For one member of the every-workstation list: per workstation, who would NOT keep access
  // if it were removed (people already ticked for that machine keep it).
  function lossByHost(m) {
    var d = state.directory, names = {}, out = [], otherAll = {};
    (d.all_hosts ? d.all_hosts.members : []).forEach(function (o) {
      if (o.guid !== m.guid) memberUsers(o).forEach(function (s) { otherAll[s] = 1; });   // still reaches everything another way
    });
    (d.all_hosts ? d.all_hosts.effective : []).forEach(function (e) { names[e.sam.toLowerCase()] = e.name || e.sam; });
    d.hosts.forEach(function (host) {
      var covered = {};
      if (host.group) host.group.effective.forEach(function (e) { covered[e.sam.toLowerCase()] = 1; });
      var lost = memberUsers(m).filter(function (s) { return !covered[s] && !otherAll[s]; });
      if (lost.length) out.push({ host: host, lost: lost.map(function (s) { return names[s] || s; }), nogroup: !host.group });
    });
    return out;
  }
  function lossList(loss, m) {
    var ul = h("ul", { class: "plain" });
    loss.forEach(function (x) {
      var who = m.type === "group" ? plural(x.lost.length, "person", "people") : "this person";
      ul.appendChild(h("li", {}, h("strong", {}, x.host.name), ": " + who + " would lose access",
        m.type === "group" && x.lost.length <= 6 ? " (" + x.lost.join(", ") + ")" : ""));
    });
    return ul;
  }

  function removeFromAll(g, m) {
    var loss = lossByHost(m), isGroup = m.type === "group";
    var body = h("div", {}, h("h2", {}, "Remove " + m.name + " from \"Who can reach every workstation\"?"),
      loss.length
        ? h("div", {}, h("p", {}, (isGroup ? "If you remove this group" : "If you remove this person") +
            ", they lose access to these workstations (they are not ticked for them one by one):"), lossList(loss, m))
        : h("p", {}, "Nobody would lose access: " + (isGroup ? "everyone in this group is" : "this person is") +
            " already ticked for every workstation."),
      h("p", { class: "mut" }, "Tip: to keep their access but manage it per workstation, use \"Give " + m.name +
        " each workstation individually\" instead."),
      h("p", { class: "row" },
        isGroup || m.type === "user" ? h("button", { onclick: function () { closeModal(); switchToPerHost(g, m); } },
          "Give " + m.name + " each workstation individually…") : null,
        h("button", { class: "danger", onclick: function (ev) { ev.target.disabled = true; membership(g.guid, m.guid, "remove").then(closeModal); } },
          "Just remove " + m.name)));
    modal(body, "Cancel");
  }

  function switchToPerHost(g, m) {
    var d = state.directory, withG = d.hosts.filter(function (x) { return x.group; }),
        noG = d.hosts.filter(function (x) { return !x.group; });
    var names = function (l) { return l.map(function (x) { return x.name; }).join(", "); };
    var go = h("button", { onclick: function () {
      // rebuild from the current state at click time
      var cur = state.directory.hosts.filter(function (x) { return x.group; });
      if (state.directory.hosts.some(function (x) { return !x.group; })) { toast("A workstation has no access group; create it first", true); return; }
      go.disabled = true;
      Promise.all(cur.map(function (host) {
        return api("POST", "/api/membership", { group_guid: host.group.guid, member_guid: m.guid, op: "add" });
      })).then(function () { return membership(g.guid, m.guid, "remove"); }).then(closeModal)
        .catch(function (e) { go.disabled = false; toast(e.message, true); load(); });
    } }, "Do it: tick every workstation, then remove from the list");
    var body = h("div", {}, h("h2", {}, "Give " + m.name + " each workstation individually"),
      h("p", {}, "This is what will happen, in this order:"),
      h("ol", {},
        h("li", {}, "Tick " + m.name + " for each of these " + withG.length + " workstations: " + (names(withG) || "none")),
        h("li", {}, "Then take " + m.name + " out of \"Who can reach every workstation\".")));
    if (noG.length) {
      go.disabled = true;
      body.appendChild(h("p", { class: "err" }, "Create the missing groups first: " + names(noG) +
        ". Without them " + m.name + " would lose access to those workstations."));
      var det = h("details", { class: "details" }, h("summary", {}, "Details"));
      noG.forEach(function (x) { if (x.ps_hint) det.appendChild(h("pre", {}, x.ps_hint)); });
      body.appendChild(det);
    } else {
      body.appendChild(h("p", {}, "Nobody loses any access today. Afterwards you can untick " + m.name +
        " for single workstations in the table."));
    }
    body.appendChild(h("p", { class: "row" }, go));
    modal(body, "Cancel");
  }

  // ------------------------------------------------------------------------------ panels
  function everyone() {
    var d = state.directory, g = d.all_hosts;
    var p = h("div", { class: "panel all" }, h("h2", {}, "Who can reach every workstation"),
      h("p", { class: "lead" }, "These people and groups see all workstations in Remote access. " +
        "The ticks further down only matter for people not listed here."));
    var details = h("details", { class: "details" }, h("summary", {}, "Details"));
    if (!g) {
      p.appendChild(h("p", { class: "empty" }, "Nobody has access to every workstation yet."));
      details.appendChild(h("p", { class: "mut" }, "The AD group behind this list (PLANK-AllHosts) does not exist yet. " +
        "Create it with this PowerShell command, then reload:"));
      details.appendChild(h("pre", {}, "New-ADGroup -Name 'PLANK-AllHosts' -GroupScope Global -GroupCategory Security -Path '" + d.plank_ou + "'"));
      p.appendChild(details);
      return p;
    }
    var list = h("div", { class: "chips" });
    g.members.forEach(function (m) {
      var isGroup = m.type === "group";
      var tip = isGroup ? (m.users || []).slice(0, 25).join(", ") + ((m.users || []).length > 25 ? ", …" : "") : (m.sam || "");
      list.appendChild(h("span", { class: "chip " + (isGroup ? "grp" : "usr") + (m.disabled ? " dis" : ""), title: tip },
        memberLabel(m),
        h("button", { class: "x", "aria-label": "Remove " + m.name + " from the every-workstation list",
          title: "Remove " + m.name, onclick: function () { removeFromAll(g, m); } }, "×")));
    });
    if (!g.members.length) list.appendChild(h("span", { class: "empty" }, "Nobody has access to every workstation yet."));
    var pick = picker(function (x) { membership(g.guid, x.guid, "add"); });
    pick.hidden = true;
    var addBtn = h("button", { class: "add", "aria-expanded": "false", onclick: function () {
      pick.hidden = !pick.hidden;
      addBtn.setAttribute("aria-expanded", pick.hidden ? "false" : "true");
      if (!pick.hidden) pick.querySelector("input").focus();
    } }, "+ Add person or group");
    list.appendChild(addBtn);
    p.appendChild(list);
    p.appendChild(pick);
    var dl = disabledLine(g); if (dl) p.appendChild(dl);
    var groups = g.members.filter(function (m) { return m.type === "group"; });
    if (groups.length) {
      var act = h("div", { class: "helpers" }, h("div", { class: "mut" },
        "Prefer to control access one workstation at a time? Move a group over:"));
      groups.forEach(function (m) {
        act.appendChild(h("button", { onclick: function () { switchToPerHost(g, m); } },
          groups.length === 1 && m.name === "Artists" ? "Switch Artists to per-workstation access…"
            : "Give " + m.name + " each workstation individually…"));
      });
      p.appendChild(act);
    }
    details.appendChild(h("p", { class: "mut" }, "AD group: " + g.name + " in " + d.plank_ou +
      ". Members of this group can reach every workstation; per-workstation groups (PLANK-<name>) grant a single machine."));
    p.appendChild(details);
    return p;
  }

  // plain-words list of who reaches this machine through the every-workstation list
  function viaAllLine() {
    var g = state.directory.all_hosts;
    if (!g || !g.members.length) return null;
    return h("div", { class: "mut viaall" }, "Also open to everyone under \"Who can reach every workstation\": " +
      g.members.map(function (m) { return m.type === "group" ? m.name + " (" + plural(m.count, "person", "people") + ")" : (m.name || m.sam); }).join(", "));
  }
  function viaAllText(ae) {
    return "has access via " + (ae.direct ? "the every-workstation list" : ae.via.join(", ")) + " (all workstations)";
  }

  function hostCard(host) {
    var st = hostStatus(host.name), g = host.group, d = state.directory;
    var online = st ? st.online : null;
    var img = host.thumb ? h("img", { class: "thumb", src: "/thumb/" + encodeURIComponent(host.name.toLowerCase()) + ".png?v=" + host.thumb })
      : h("div", { class: "thumb" });
    var card = h("div", { class: "card" },
      h("div", { class: "top" }, img, h("div", {},
        h("strong", {}, host.name), h("br"),
        h("span", { class: "dot " + (online === true ? "on" : online === false ? "off" : "") }),
        online === true ? (st.busy ? "online, busy" : "online") : online === false ? ("offline" + (st.reason ? " (" + st.reason + ")" : "")) : "status unknown",
        host.disabled ? h("span", { class: "err" }, " computer disabled") : null)));
    if (st && st.connected_users && st.connected_users.length)
      card.appendChild(h("div", {}, "Connected: " + st.connected_users.join(", ")));
    if (!g) {
      card.appendChild(h("div", { class: "err" }, "group missing: PLANK-" + host.name));
      if (host.ps_hint) card.appendChild(h("pre", {}, host.ps_hint));
    } else {
      card.appendChild(chips(g));
      var dl = disabledLine(g); if (dl) card.appendChild(dl);
      card.appendChild(picker(function (x) { membership(g.guid, x.guid, "add"); }));
      var va = viaAllLine(); if (va) card.appendChild(va);
    }
    if (state.thumbs && host.thumb_ok) card.appendChild(thumbControls(host));
    return card;
  }

  function thumbControls(host) {
    var file = h("input", { type: "file", accept: "image/png,image/jpeg", onchange: function () {
      var f = file.files[0]; if (!f) return;
      if (f.size > 8 * 1024 * 1024) { toast("Image is larger than 8 MB", true); return; }
      var rd = new FileReader();
      rd.onload = function () {
        var b64 = String(rd.result).split(",")[1] || "";
        api("POST", "/api/thumbnail", { host: host.name, op: "set", image_b64: b64 }).then(function () {
          toast("Thumbnail saved"); load();
        }).catch(function (e) { toast(e.message, true); });
      };
      rd.readAsDataURL(f);
    } });
    return h("div", { class: "mut" }, "Thumbnail: ", file, " ",
      host.thumb ? h("button", { onclick: function () {
        api("POST", "/api/thumbnail", { host: host.name, op: "delete" }).then(load).catch(function (e) { toast(e.message, true); });
      } }, "Remove") : null);
  }

  function matrix() {
    var d = state.directory, users = {}, hosts = d.hosts;
    function add(g) { if (g) g.effective.forEach(function (e) { users[e.sam] = e.name; }); }
    add(d.all_hosts); hosts.forEach(function (x) { add(x.group); });
    var sams = Object.keys(users).sort();
    var t = h("table"), hr = h("tr", {}, h("th", { class: "l" }, "User"));
    hr.appendChild(h("th", { class: "rot" }, "All workstations"));
    hosts.forEach(function (x) { hr.appendChild(h("th", { class: "rot" }, x.name)); });
    t.appendChild(hr);
    sams.forEach(function (s) {
      var tr = h("tr", {}, h("td", { class: "l" }, users[s] + " (" + s + ")"));
      var ae = hasSam(d.all_hosts, s);
      tr.appendChild(h("td", { title: ae ? viaAllText(ae) : "" }, ae ? h("span", { class: "gtick", "aria-label": viaAllText(ae) }, "\u2713") : ""));
      hosts.forEach(function (x) {
        var e = hasSam(x.group, s), td = h("td");
        if (!x.group) { td.textContent = "-"; }
        else if (ae && !e) {
          td.title = viaAllText(ae);
          td.appendChild(h("span", { class: "gtick", "aria-label": viaAllText(ae) }, "\u2713"));
        }
        else if (e && !e.direct) { td.textContent = "✓"; td.title = "locked: via " + e.via.join(", "); td.className = "mut"; }
        else {
          var cb = h("input", { type: "checkbox", onchange: function () {
            membership(x.group.guid, e ? e.guid : lookupGuid(s), cb.checked ? "add" : "remove");
          } });
          cb.checked = !!e; td.appendChild(cb);
        }
        tr.appendChild(td);
      });
      t.appendChild(tr);
    });
    return h("div", { class: "panel scroll" }, t);
  }
  function lookupGuid(sam) {
    var d = state.directory, gs = [d.all_hosts].concat(d.hosts.map(function (x) { return x.group; }));
    for (var i = 0; i < gs.length; i++) { var e = hasSam(gs[i], sam); if (e) return e.guid; }
    return "";
  }

  function usersView() {
    var d = state.directory, users = {};
    [d.all_hosts].concat(d.hosts.map(function (x) { return x.group; })).forEach(function (g) {
      if (g) g.effective.forEach(function (e) { users[e.sam] = e.name; });
    });
    var sams = Object.keys(users).sort();
    var sel = h("select", { onchange: function () { pickUser = sel.value; render(); } }, h("option", { value: "" }, "Choose a user..."));
    sams.forEach(function (s) { var o = h("option", { value: s }, users[s] + " (" + s + ")"); if (s === pickUser) o.selected = true; sel.appendChild(o); });
    var p = h("div", { class: "panel" }, h("h2", {}, "Per-user view"), sel);
    if (pickUser) {
      var ul = h("ul");
      var ae = hasSam(d.all_hosts, pickUser);
      if (ae) ul.appendChild(h("li", {}, "All workstations" + (ae.direct ? "" : " (via " + ae.via.join(", ") + ")")));
      d.hosts.forEach(function (x) {
        var e = hasSam(x.group, pickUser);
        if (e) ul.appendChild(h("li", {}, x.name + (e.direct ? "" : " via " + e.via.join(", "))));
      });
      p.appendChild(ul);
      var out = h("pre", { hidden: true });
      p.appendChild(h("button", { onclick: function () {
        api("GET", "/api/verify/" + encodeURIComponent(pickUser)).then(function (j) {
          out.hidden = false; out.textContent = JSON.stringify(j, null, 2);
        }).catch(function (e) { out.hidden = false; out.textContent = e.message; });
      } }, "Verify with broker"));
      p.appendChild(out);
    }
    return p;
  }

  // ------------------------------------------------------------------------------ render
  function loginForm() {
    var u = h("input", { placeholder: "Username", autocomplete: "username" });
    var p = h("input", { type: "password", placeholder: "Password", autocomplete: "current-password" });
    var err = h("div", { class: "err" });
    function go() {
      err.textContent = "";
      api("POST", "/api/login", { username: u.value, password: p.value }).then(function () {
        return api("GET", "/api/me");
      }).then(function (j) { me = j.user; csrf = j.csrf; return load(); })
        .catch(function (e) { err.textContent = e.message; });
    }
    p.addEventListener("keydown", function (e) { if (e.key === "Enter") go(); });
    return h("div", { class: "login" }, h("h2", {}, "Sign in with your studio account"), u, p,
      h("button", { onclick: go }, "Sign in"), err);
  }

  function render() {
    var app = $("app");
    app.textContent = "";
    $("logout").hidden = $("refresh").hidden = !me;
    $("who").textContent = me ? me.name : "";
    if (!me) { app.appendChild(loginForm()); return; }
    if (!state) { app.textContent = "Loading..."; return; }
    healthLine();
    var tabs = h("div", { class: "tabs" });
    [["hosts", "Hosts"], ["matrix", "Users x workstations"], ["users", "Per user"]].forEach(function (t) {
      tabs.appendChild(h("button", { class: view === t[0] ? "on" : "", onclick: function () { view = t[0]; render(); } }, t[1]));
    });
    app.appendChild(everyone());
    app.appendChild(tabs);
    if (view === "hosts") {
      var c = h("div", { class: "cards" });
      state.directory.hosts.forEach(function (x) { c.appendChild(hostCard(x)); });
      app.appendChild(c);
    } else if (view === "matrix") app.appendChild(matrix());
    else app.appendChild(usersView());
  }

  boot();
})();
