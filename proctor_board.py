"""Proctor Board: who owns which student ticket during a live lab event.

Every proctor's Patch watcher (proctor_kit/webex_tickets.py) posts small events here:
  message   a student wrote to Patch          -> ticket opens (or reopens), waiting on a proctor
  reply     a proctor's session answered      -> owner = that proctor, waiting on the student
  resolve   the proctor closed it (+ fix slug) -> resolved, linked to the fixes/ file in git
The board is a live view for the proctors in the room and is meant to be wiped after the
event (Clear board, or Start Patch for the next event). What's learned does NOT live here:
fixes and skills go to git in proctor_kit as before.

Privacy: this holds student emails, first names and ~200 characters of each message, never
attachments, credentials or POD secrets. It lives in data/proctor_board.db (gitignored),
separate from pod_state.db so it can never touch the pipeline's tables.
"""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, jsonify, make_response, request

DB_PATH = Path(__file__).parent / "data" / "proctor_board.db"
TEXT_MAX = 200
STATUSES = ("open", "answered", "working", "escalated", "resolved")
_lock = threading.Lock()

board_bp = Blueprint("proctor_board", __name__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS tickets (
            email TEXT PRIMARY KEY, name TEXT, session TEXT, pod TEXT, space TEXT,
            status TEXT NOT NULL DEFAULT 'open', owner TEXT,
            last_from TEXT, last_text TEXT, last_at TEXT,
            first_at TEXT, waiting_since TEXT, fix TEXT, note TEXT,
            messages INTEGER NOT NULL DEFAULT 0, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id TEXT UNIQUE,
            at TEXT, email TEXT, kind TEXT, actor TEXT, text TEXT);
    """)
    return c


def _clip(s) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= TEXT_MAX else s[:TEXT_MAX - 1] + "…"


def _name_from(email: str, given: str | None) -> str:
    # Webex display names can be wrong (a student once showed as someone else); prefer
    # what the caller passes, else the email username.
    return (given or "").strip() or email.split("@")[0]


def apply_event(ev: dict) -> dict:
    """Apply one event. Idempotent per msg_id: both proctors' watchers post the same
    student message, and only the first one counts."""
    kind = (ev.get("kind") or "").strip()
    email = (ev.get("email") or "").strip().lower()
    if kind not in ("message", "reply", "resolve", "claim", "status", "note") or "@" not in email:
        raise ValueError("need kind (message|reply|resolve|claim|status|note) and a student email")
    actor = (ev.get("proctor") or "").strip() or None
    at = ev.get("at") or _now()
    msg_id = (ev.get("msg_id") or "").strip() or None
    with _lock:
        c = _db()
        try:
            if msg_id and c.execute("SELECT 1 FROM events WHERE msg_id=?", (msg_id,)).fetchone():
                return {"ok": True, "duplicate": True}
            row = c.execute("SELECT * FROM tickets WHERE email=?", (email,)).fetchone()
            if not row:
                c.execute("INSERT INTO tickets (email, name, first_at, status, updated_at) VALUES (?,?,?,?,?)",
                          (email, _name_from(email, ev.get("name")), at, "open", _now()))
                row = c.execute("SELECT * FROM tickets WHERE email=?", (email,)).fetchone()
            sets: dict = {"updated_at": _now()}
            for k in ("session", "pod", "space"):
                if ev.get(k):
                    sets[k] = str(ev[k])
            if ev.get("name") and not row["name"]:
                sets["name"] = ev["name"]
            text = _clip(ev.get("text"))
            if kind == "message":
                sets.update(last_from="student", last_text=text, last_at=at,
                            messages=(row["messages"] or 0) + 1)
                # A new student message always needs a proctor again, even on a resolved ticket.
                # Never touch the owner here: the watcher only knows "me/other", not who.
                if row["status"] != "open":
                    sets.update(status="open", waiting_since=at)
                elif not row["waiting_since"]:
                    sets["waiting_since"] = at
            elif kind == "reply":
                sets.update(last_from=actor or "proctor", last_text=text, last_at=at,
                            status="answered", waiting_since=None)
                if actor:
                    sets["owner"] = actor
            elif kind == "resolve":
                sets.update(status="resolved", waiting_since=None)
                if ev.get("fix"):
                    sets["fix"] = str(ev["fix"])
                if actor and not row["owner"]:
                    sets["owner"] = actor
            elif kind == "claim":
                sets["owner"] = actor
            elif kind == "status":
                st = ev.get("status")
                if st not in STATUSES:
                    raise ValueError(f"status must be one of {', '.join(STATUSES)}")
                sets["status"] = st
                sets["waiting_since"] = (row["waiting_since"] or _now()) if st == "open" else None
            if "note" in ev:
                sets["note"] = _clip(ev.get("note")) or None
            c.execute(f"UPDATE tickets SET {', '.join(k + '=?' for k in sets)} WHERE email=?",
                      (*sets.values(), email))
            c.execute("INSERT INTO events (msg_id, at, email, kind, actor, text) VALUES (?,?,?,?,?,?)",
                      (msg_id, at, email, kind, actor or ("student" if kind == "message" else None),
                       text or ev.get("fix") or ev.get("status") or ""))
            c.commit()
            return {"ok": True}
        finally:
            c.close()


def snapshot() -> dict:
    with _lock:
        c = _db()
        try:
            tickets = [dict(r) for r in c.execute("SELECT * FROM tickets")]
            events = [dict(r) for r in c.execute(
                "SELECT e.*, t.name, t.pod FROM events e LEFT JOIN tickets t ON t.email=e.email "
                "ORDER BY e.id DESC LIMIT 60")]
        finally:
            c.close()
    owners: dict[str, dict] = {}
    for t in tickets:
        o = owners.setdefault(t["owner"] or "unassigned", {"open": 0, "answered": 0, "resolved": 0, "total": 0})
        o["total"] += 1
        o["resolved" if t["status"] == "resolved" else "open" if t["status"] == "open" else "answered"] += 1
    return {"tickets": tickets, "events": events, "owners": owners, "now": _now()}


# ---------------- routes ----------------

@board_bp.route("/api/board", methods=["GET"])
def api_board():
    return jsonify(snapshot())


@board_bp.route("/api/board/event", methods=["POST"])
def api_board_event():
    try:
        return jsonify(apply_event(request.get_json(force=True) or {}))
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@board_bp.route("/api/board/ticket/<email>", methods=["DELETE"])
def api_board_delete(email):
    with _lock:
        c = _db()
        c.execute("DELETE FROM tickets WHERE email=?", (email.lower(),))
        c.execute("DELETE FROM events WHERE email=?", (email.lower(),))
        c.commit()
        c.close()
    return jsonify({"ok": True})


def clear_board() -> None:
    with _lock:
        c = _db()
        c.execute("DELETE FROM tickets")
        c.execute("DELETE FROM events")
        c.commit()
        c.close()


@board_bp.route("/api/board", methods=["DELETE"])
def api_board_clear():
    clear_board()
    return jsonify({"ok": True})


@board_bp.route("/board")
def board_page():
    resp = make_response(BOARD_HTML)
    resp.headers["Cache-Control"] = "no-store"
    return resp


BOARD_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Proctor Board</title>
<style>
  :root { --bg:#0a1220; --card:#0f1b2d; --line:#1a2d4a; --txt:#e0e8f0; --dim:#7a8ca0;
          --open:#ff4757; --ans:#02c8ff; --work:#fbab18; --esc:#c084fc; --res:#00e68a; }
  * { box-sizing:border-box; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--txt);
         font:13px -apple-system, "Segoe UI", sans-serif; }
  h1 { font-size:18px; margin:0; display:flex; align-items:center; gap:10px; }
  .top { display:flex; justify-content:space-between; align-items:center; margin-bottom:14px; flex-wrap:wrap; gap:10px; }
  .score { display:flex; gap:8px; flex-wrap:wrap; }
  .chip { border:1px solid var(--line); background:var(--card); border-radius:8px; padding:6px 10px; min-width:110px; }
  .chip b { font-size:15px; display:block; }
  .chip small { color:var(--dim); }
  .btn { background:#13243a; border:1px solid var(--line); color:var(--txt); border-radius:5px;
         padding:5px 9px; cursor:pointer; font-size:12px; }
  .btn:hover { border-color:#02c8ff; }
  .btn.danger { border-color:#7f1d1d; color:#fca5a5; }
  .wrap { display:grid; grid-template-columns: 1fr 320px; gap:14px; }
  .lanes { display:grid; grid-template-columns: repeat(4, minmax(200px,1fr)); gap:10px; align-items:start; }
  .lane { background:#0c1626; border:1px solid var(--line); border-radius:8px; padding:8px; min-height:120px; }
  .lane h2 { font-size:12px; text-transform:uppercase; letter-spacing:.06em; margin:2px 4px 8px; display:flex; justify-content:space-between; }
  .card { background:var(--card); border:1px solid var(--line); border-left:4px solid var(--dim);
          border-radius:6px; padding:8px; margin-bottom:8px; }
  .card.open { border-left-color:var(--open); } .card.answered { border-left-color:var(--ans); }
  .card.working { border-left-color:var(--work); } .card.escalated { border-left-color:var(--esc); }
  .card.resolved { border-left-color:var(--res); opacity:.75; }
  .card.hot { box-shadow:0 0 0 1px var(--open), 0 0 12px rgba(255,71,87,.35); animation: pulse 2s infinite; }
  @keyframes pulse { 50% { box-shadow:0 0 0 1px var(--open), 0 0 2px rgba(255,71,87,.1); } }
  .row { display:flex; justify-content:space-between; gap:6px; align-items:center; }
  .name { font-weight:600; }
  .pod { font-size:11px; background:#13243a; border-radius:4px; padding:1px 6px; color:#9fd8ff; }
  .msg { color:#c5d0dc; margin:6px 0; font-size:12px; line-height:1.35; word-break:break-word; }
  .meta { color:var(--dim); font-size:11px; }
  .owner { font-size:11px; border-radius:10px; padding:1px 8px; font-weight:600; color:#0a1220; }
  .tools { display:flex; gap:4px; margin-top:6px; flex-wrap:wrap; }
  .tools select, .tools button { font-size:11px; padding:2px 5px; background:#13243a; color:var(--txt);
          border:1px solid var(--line); border-radius:4px; cursor:pointer; }
  .feed { background:#0c1626; border:1px solid var(--line); border-radius:8px; padding:8px; max-height:80vh; overflow:auto; }
  .feed h2 { font-size:12px; text-transform:uppercase; letter-spacing:.06em; margin:2px 4px 8px; }
  .ev { border-bottom:1px solid #13243a; padding:6px 4px; font-size:12px; }
  .ev .t { color:var(--dim); font-size:11px; }
  .empty { color:var(--dim); text-align:center; padding:18px 4px; font-size:12px; }
  .fix { font-size:11px; color:var(--res); }
  @media (max-width: 1100px) { .wrap { grid-template-columns:1fr; } .lanes { grid-template-columns: repeat(2,1fr); } }
</style></head>
<body>
<div class="top">
  <h1>&#x1FA79; Proctor Board <span class="meta" id="sub"></span></h1>
  <div class="score" id="score"></div>
  <div>
    <label class="meta">I am <input id="me" class="btn" style="width:110px" placeholder="your name"></label>
    <button class="btn danger" onclick="clearBoard()" title="Wipe every ticket. Fixes and skills stay in git.">Clear board</button>
  </div>
</div>
<div class="wrap">
  <div class="lanes" id="lanes"></div>
  <div class="feed"><h2>Live feed</h2><div id="feed"></div></div>
</div>
<script>
const LANES = [
  ["open", "&#x1F6A8; Needs a proctor"],
  ["working", "&#x1F527; Working on it"],
  ["answered", "&#x1F4AC; Waiting on student"],
  ["resolved", "&#x2705; Resolved"],
];
const PALETTE = ["#fbab18","#c084fc","#22d3ee","#f472b6","#a3e635","#fb923c","#60a5fa"];
const me = document.getElementById('me');
me.value = localStorage.getItem('board_me') || '';
me.oninput = me.onchange = () => localStorage.setItem('board_me', me.value.trim());
let owners = [];
function color(o) {
  if (!o) return "#445566";
  if (!owners.includes(o)) owners.push(o);
  return PALETTE[owners.indexOf(o) % PALETTE.length];
}
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function ago(iso, now) {
  if (!iso) return "";
  const s = Math.max(0, (Date.parse(now) - Date.parse(iso)) / 1000);
  if (s < 60) return Math.round(s) + "s"; if (s < 3600) return Math.round(s/60) + "m";
  return Math.floor(s/3600) + "h" + Math.round((s%3600)/60) + "m";
}
async function send(ev) {
  const r = await fetch('/api/board/event', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(ev)});
  if (!r.ok) alert((await r.json()).error || 'failed');
  load();
}
function claim(email) {
  const who = me.value.trim() || prompt("Your name?");
  if (!who) return; me.value = who; localStorage.setItem('board_me', who);
  send({kind:'claim', email, proctor: who});
}
function setStatus(email, status) { send({kind:'status', email, status, proctor: me.value.trim() || null}); }
function note(email, cur) {
  const n = prompt("Note for the other proctors (visible on the board):", cur || "");
  if (n !== null) send({kind:'note', email, note: n, proctor: me.value.trim() || null});
}
async function drop(email) {
  if (!confirm("Remove " + email + " from the board?")) return;
  await fetch('/api/board/ticket/' + encodeURIComponent(email), {method:'DELETE'}); load();
}
async function clearBoard() {
  if (!confirm("Clear the whole board? Use this after the event. Fixes and skills in git are not touched.")) return;
  await fetch('/api/board', {method:'DELETE'}); load();
}
function card(t, now) {
  const waiting = t.status === 'open' && t.waiting_since ? ago(t.waiting_since, now) : '';
  const hot = t.status === 'open' && t.waiting_since && (Date.parse(now) - Date.parse(t.waiting_since)) > 5*60*1000;
  const opts = ["open","working","answered","escalated","resolved"].map(s =>
    `<option value="${s}" ${s===t.status?'selected':''}>${s}</option>`).join('');
  return `<div class="card ${t.status} ${hot?'hot':''}">
    <div class="row"><span class="name">${esc(t.name)}</span>
      ${t.pod ? `<span class="pod">${esc(t.pod)}</span>` : `<span class="pod" style="color:#fbab18">no POD yet</span>`}</div>
    <div class="row" style="margin-top:4px">
      <span class="owner" style="background:${color(t.owner)}">${esc(t.owner || 'unassigned')}</span>
      <span class="meta">${waiting ? '&#x23F1; waiting ' + waiting : (t.last_at ? ago(t.last_at, now) + ' ago' : '')}</span></div>
    <div class="msg"><span class="meta">${esc(t.last_from === 'student' ? 'student' : t.last_from || '')}:</span> ${esc(t.last_text)}</div>
    ${t.note ? `<div class="meta">&#x1F4DD; ${esc(t.note)}</div>` : ''}
    ${t.fix ? `<div class="fix">&#x1F4DA; fixes/${esc(t.fix)}</div>` : ''}
    <div class="meta">${esc(t.space || '')}${t.session ? ' · session ' + esc(t.session) : ''} · ${t.messages} msg</div>
    <div class="tools">
      <button onclick="claim('${esc(t.email)}')">Claim</button>
      <select onchange="setStatus('${esc(t.email)}', this.value)">${opts}</select>
      <button onclick="note('${esc(t.email)}', ${esc(JSON.stringify(t.note||''))})">Note</button>
      <button onclick="drop('${esc(t.email)}')" title="Remove from board">&#x2715;</button>
    </div></div>`;
}
const VERB = {message:"wrote", reply:"replied to", resolve:"resolved", claim:"claimed", status:"set status of", note:"noted on"};
async function load() {
  let d;
  try { d = await (await fetch('/api/board')).json(); } catch (e) { document.getElementById('sub').textContent = 'offline'; return; }
  const order = {open:0, escalated:1, working:2, answered:3, resolved:4};
  d.tickets.sort((a,b) => (order[a.status]-order[b.status]) || String(a.waiting_since||a.last_at).localeCompare(String(b.waiting_since||b.last_at)));
  document.getElementById('lanes').innerHTML = LANES.map(([st, label]) => {
    const ts = d.tickets.filter(t => st === 'working' ? (t.status === 'working' || t.status === 'escalated') : t.status === st);
    return `<div class="lane"><h2><span>${label}</span><span>${ts.length}</span></h2>
      ${ts.map(t => card(t, d.now)).join('') || '<div class="empty">nothing here</div>'}</div>`;
  }).join('');
  const open = d.tickets.filter(t => t.status === 'open').length;
  document.getElementById('sub').textContent = `${d.tickets.length} students · ${open} waiting on a proctor · updated ${new Date().toLocaleTimeString()}`;
  document.getElementById('score').innerHTML = Object.entries(d.owners).sort((a,b) => b[1].total - a[1].total).map(([o, s]) =>
    `<div class="chip" style="border-color:${color(o === 'unassigned' ? null : o)}"><b>${esc(o)}</b>
     <small>${s.total} students · ${s.resolved} resolved${s.open ? ' · ' + s.open + ' waiting' : ''}</small></div>`).join('');
  document.getElementById('feed').innerHTML = d.events.map(e =>
    `<div class="ev"><div class="t">${ago(e.at, d.now)} ago${e.pod ? ' · ' + esc(e.pod) : ''}</div>
     <b style="color:${e.kind === 'message' ? '#e0e8f0' : color(e.actor)}">${esc(e.kind === 'message' ? (e.name || e.email) : (e.actor || 'someone'))}</b>
     ${VERB[e.kind] || e.kind} ${e.kind === 'message' ? 'Patch' : esc(e.name || e.email)}
     ${e.text ? `<div class="meta">${esc(e.text)}</div>` : ''}</div>`).join('') || '<div class="empty">quiet so far</div>';
}
load();
// Don't redraw under someone who is picking a status in a dropdown.
setInterval(() => { const a = document.activeElement; if (!(a && a.closest && a.closest('.lanes') && a.tagName === 'SELECT')) load(); }, 4000);
</script>
</body></html>"""
