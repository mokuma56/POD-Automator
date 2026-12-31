"""Proctor Board pass-through: the dashboard's 🎫 Tickets view shows the shared board that lives on the
One Lab proctor console (seats.usc-engineering.com, one_lab_proctor/seat_site/board.py).

There is no board here: no database and no page of its own. The console holds the tickets so every proctor
sees the same board from anywhere; this proxies its page and API under /board and /api/board, signed with
this proctor's console key, so the Tickets view works in an iframe (the console itself refuses framing and
its sign-in cookie is SameSite=Strict).

.env (gitignored), read on every request so it can be set without a restart:
  PROCTOR_BOARD_KEY  this proctor's One Lab proctor-console key (actions here are done as that proctor)
  PROCTOR_BOARD_URL  default https://seats.usc-engineering.com:5000/proctor
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from flask import Blueprint, Response, jsonify, request

import lab_secrets

board_bp = Blueprint("proctor_board", __name__)
DEFAULT_URL = "https://seats.usc-engineering.com:5000/proctor"


def _remote(path: str, body: dict | None = None, timeout: int = 10) -> tuple[int, bytes, str]:
    key = lab_secrets.get("PROCTOR_BOARD_KEY")
    if not key:
        return 503, json.dumps({"error": "Set PROCTOR_BOARD_KEY (your proctor-console key) in pod_automator/.env"}).encode(), \
            "application/json"
    base = (lab_secrets.get("PROCTOR_BOARD_URL") or DEFAULT_URL).rstrip("/")
    rq = urllib.request.Request(base + path, method="POST" if body is not None else "GET",
                                data=json.dumps(body).encode() if body is not None else None,
                                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, r.read(), r.headers.get("Content-Type", "application/json")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "application/json")
    except (OSError, ValueError) as e:
        return 502, json.dumps({"error": f"proctor console not reachable: {e.__class__.__name__}"}).encode(), \
            "application/json"


@board_bp.route("/board")
def board_page():
    status, body, ctype = _remote("/board")
    if not ctype.startswith("text/html") or status != 200:
        try:
            msg = json.loads(body).get("error", "")
        except ValueError:
            msg = f"proctor console answered {status}"
        body = (f"<body style='background:#0a1220;color:#e0e8f0;font:14px sans-serif;padding:20px'>"
                f"<h3>Proctor Board unavailable</h3><p>{msg or 'Check PROCTOR_BOARD_KEY.'}</p></body>").encode()
        status, ctype = 200, "text/html; charset=utf-8"
    resp = Response(body, status=status, content_type=ctype)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@board_bp.route("/api/board", methods=["GET"])
def api_board():
    status, body, ctype = _remote("/api/board")
    return Response(body, status=status, content_type=ctype)


@board_bp.route("/api/board/ticket", methods=["GET"])
def api_board_ticket():
    from urllib.parse import quote
    status, body, ctype = _remote("/api/board/ticket?email=" + quote(request.args.get("email", ""), safe=""))
    return Response(body, status=status, content_type=ctype)


@board_bp.route("/api/board/<action>", methods=["POST"])
def api_board_action(action):
    # No "clear" here: anyone on the LAN can reach this port, and it acts with this proctor's key.
    if action not in ("event", "delete"):
        return jsonify({"error": "unknown board action"}), 404
    status, body, ctype = _remote(f"/api/board/{action}", request.get_json(silent=True) or {})
    return Response(body, status=status, content_type=ctype)


def clear_board() -> None:
    """Start Patch: wipe the shared board for the new event (only works with the owner's key)."""
    _remote("/api/board/clear", {})
