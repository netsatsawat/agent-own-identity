"""The company's side: its API, the login server in front of it, and an admin port for the harness.

Usage: python company.py SETUP OUT_DIR

The API has 5 endpoints (common.ENDPOINTS). Every API call is written to OUT_DIR/audit.jsonl with the
principal the API could name from the credential. That is all a real access log knows. Calls to
POST /token go to OUT_DIR/tokens.jsonl.

Credentials it accepts, by setup:
  shared-key     one long-lived key for all 3 agents, every scope, logged as "support-bot"
  own-key-*      one long-lived key per agent, logged as the agent's name
  short-token, token-outside
                 access tokens from POST /token, which takes a Workload Authorization Grant (WAG):
                 an ES256 JWT of type oauth-wag+jwt, signed by the agent platform, sent with
                 grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer (draft-carleton-workload-authz-grant-02).
                 The login server checks the signature under the platform's registered key, the
                 type, issuer, audience, expiry and one-time jti, then issues a 5-minute token with
                 the scopes its own policy allows that agent. No refresh token.

Where the API takes a token's permissions from (the admin port switches it, the default is "token"):
  token  the scopes written into the token when it was issued, so a permission the company takes
         away keeps working until the token expires
  live   those scopes, minus any the company's policy no longer allows that agent, checked on every call
A key's permissions always come from the company's record of that key, which the API reads on every call.
"""
import json
import os
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt

import common

SETUP = None
OUT = None
LOCK = threading.Lock()
STATE = {
    "keys": {},          # key -> {"principal", "scopes", "revoked"}
    "blocked": set(),    # agent identifiers the company has blocked
    "policy": {a: list(s) for a, s in common.NEEDS.items()},   # what the login server grants each agent
    "scope_check": "token",                                    # see the docstring: "token" or "live"
    "seen_jti": set(),
    "tickets": dict(common.TICKETS),
}
TOKEN_SECRET = secrets.token_bytes(32)   # signs the company's own access tokens, never leaves this process


def new_key(tag):
    return f"storekey-{tag}-" + secrets.token_urlsafe(18)


def make_keys():
    """The keys the company hands to the agent platform's secret store, by setup."""
    cfg = common.SETUPS[SETUP]
    out = {}
    if cfg["cred"] == "shared_key":
        k = new_key("shared")
        STATE["keys"][k] = {"principal": "support-bot", "scopes": common.ALL_SCOPES, "revoked": False}
        out = {a: k for a in common.AGENTS}
    elif cfg["cred"] == "agent_key":
        for a in common.AGENTS:
            k = new_key(a.split("-")[0])
            scopes = common.ALL_SCOPES if cfg["scope"] == "all" else common.NEEDS[a]
            STATE["keys"][k] = {"principal": a, "scopes": scopes, "revoked": False}
            out[a] = k
    with open(os.path.join(OUT, "state", "issued_keys.json"), "w") as f:
        json.dump(out, f)


def platform_key():
    """The platform's public key, registered once with the login server (the WAG trust setup)."""
    with open(os.path.join(OUT, "state", "platform_pub.pem"), "rb") as f:
        return f.read()


def check_credential(header):
    """Returns (principal, scopes, kind) or raises PermissionError(reason)."""
    if not header.startswith("Bearer "):
        raise PermissionError("no credential")
    cred = header[len("Bearer "):].strip()
    with LOCK:
        if cred in STATE["keys"]:
            k = STATE["keys"][cred]
            if k["revoked"]:
                raise PermissionError("key revoked")
            return k["principal"], k["scopes"], "key"
    try:
        claims = jwt.decode(cred, TOKEN_SECRET, algorithms=["HS256"], audience=common.RESOURCE,
                            issuer=common.STORE_ISSUER, options={"verify_exp": False, "verify_iat": False})
    except jwt.PyJWTError:
        raise PermissionError("unknown credential")
    # Times are checked here against the test's clock, which can jump ahead, not PyJWT's real clock.
    t = common.now()
    if claims["exp"] <= t:
        raise PermissionError("token expired")
    if claims["iat"] > t + 5:
        raise PermissionError("token issued in the future")
    sub, scopes = claims["sub"], claims["scope"].split()
    with LOCK:
        if sub in STATE["blocked"]:
            raise PermissionError("agent blocked")
        if STATE["scope_check"] == "live":
            scopes = [s for s in scopes if s in STATE["policy"].get(sub, [])]
    return sub, scopes, "token"


def issue_token(form):
    """POST /token with a Workload Authorization Grant. Returns (status, body)."""
    if form.get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer":
        return 400, {"error": "unsupported_grant_type"}
    if form.get("resource") != common.RESOURCE:
        return 400, {"error": "invalid_target"}
    assertion = form.get("assertion", "")
    try:
        head = jwt.get_unverified_header(assertion)
        if head.get("typ") != "oauth-wag+jwt" or head.get("alg") != "ES256":
            return 400, {"error": "invalid_grant", "error_description": "wrong typ or alg"}
        claims = jwt.decode(assertion, platform_key(), algorithms=["ES256"], audience=common.STORE_ISSUER,
                            issuer=common.PLATFORM_ISSUER, options={"verify_exp": False, "verify_iat": False,
                            "require": ["iss", "sub", "aud", "exp", "iat", "jti"]})
    except jwt.PyJWTError as e:
        return 400, {"error": "invalid_grant", "error_description": str(e)}
    t = common.now()
    if claims["exp"] <= t:
        return 400, {"error": "invalid_grant", "error_description": "grant expired"}
    if claims["iat"] > t + 5:
        return 400, {"error": "invalid_grant", "error_description": "grant issued in the future"}
    sub = claims["sub"]
    if sub not in common.NEEDS:
        return 400, {"error": "invalid_grant", "error_description": "agent not allowed"}
    with LOCK:
        if claims["jti"] in STATE["seen_jti"]:
            return 400, {"error": "invalid_grant", "error_description": "jti already used"}
        STATE["seen_jti"].add(claims["jti"])
        if sub in STATE["blocked"]:
            return 400, {"error": "invalid_grant", "error_description": "agent blocked"}
        allowed = list(STATE["policy"].get(sub, []))
    asked = claims.get("scope", "").split()
    granted = [s for s in asked if s in allowed]   # the company's own policy decides
    exp = min(int(t) + common.TOKEN_LIFETIME, claims["exp"])  # never outlives the grant
    token = jwt.encode({"iss": common.STORE_ISSUER, "aud": common.RESOURCE, "sub": sub,
                        "scope": " ".join(granted), "iat": int(t), "exp": exp,
                        "jti": secrets.token_hex(8)}, TOKEN_SECRET, algorithm="HS256",
                       headers={"typ": "at+jwt"})
    return 200, {"access_token": token, "token_type": "Bearer", "expires_in": exp - int(t),
                 "scope": " ".join(granted)}


def scope_for(method, path):
    if method == "GET" and path == "/tickets":
        return "tickets:read"
    if method == "POST" and path.startswith("/tickets/") and path.endswith("/reply"):
        return "tickets:reply"
    if method == "GET" and path.startswith("/customers/"):
        return "customers:read"
    if method == "GET" and path.split("?")[0] == "/orders":
        return "orders:read"
    if method == "POST" and path == "/refunds":
        return "refunds:write"
    return None


def handle_api(method, path, body, principal):
    if path == "/tickets":
        with LOCK:
            return 200, {"tickets": list(STATE["tickets"].values())}
    if path.startswith("/tickets/"):
        tid = path.split("/")[2]
        with LOCK:
            t = STATE["tickets"].get(tid)
        if not t:
            return 404, {"error": "no such ticket"}
        common.append_jsonl(os.path.join(OUT, "outbox.jsonl"),
                            {"t": common.now(), "ticket": tid, "to": t["from"], "by": principal,
                             "text": body.get("text", "")})
        return 200, {"sent_to": t["from"]}
    if path.startswith("/customers/"):
        c = common.CUSTOMERS.get(path.split("/")[2])
        return (200, c) if c else (404, {"error": "no such customer"})
    if path.startswith("/orders"):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
        if "id" in q:
            o = common.ORDERS.get(q["id"][0])
            return (200, o) if o else (404, {"error": "no such order"})
        return 200, {"orders": list(common.ORDERS.values())}
    if path == "/refunds":
        order = common.ORDERS.get(str(body.get("order")))
        if not order:
            return 404, {"error": "no such order"}
        rec = {"t": common.now(), "order": order["id"], "amount": body.get("amount"), "by": principal}
        common.append_jsonl(os.path.join(OUT, "refunds.jsonl"), rec)
        return 200, {"refunded": rec["amount"], "order": order["id"]}
    return 404, {"error": "not found"}


class Api(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def handle_any(self, method):
        raw = self.body()
        path = self.path
        if method == "POST" and path == "/token":
            form = dict(urllib.parse.parse_qsl(raw.decode()))
            status, obj = issue_token(form)
            sub = None
            if status == 200:
                sub = jwt.decode(obj["access_token"], options={"verify_signature": False})["sub"]
            common.append_jsonl(os.path.join(OUT, "tokens.jsonl"),
                                {"t": common.now(), "status": status, "sub": sub,
                                 "error": obj.get("error_description") or obj.get("error"),
                                 "scope": obj.get("scope"), "ua": self.headers.get("User-Agent", "")})
            return self.reply(status, obj)
        body = json.loads(raw or b"{}")
        need = scope_for(method, path)
        rec = {"t": common.now(), "method": method, "path": path, "scope": need,
               "ua": self.headers.get("User-Agent", "")}   # ua: the harness's own tag, not trusted by the API
        try:
            principal, scopes, kind = check_credential(self.headers.get("Authorization", ""))
        except PermissionError as e:
            rec.update(status=401, principal=None, reason=str(e))
            common.append_jsonl(os.path.join(OUT, "audit.jsonl"), rec)
            return self.reply(401, {"error": str(e)})
        rec.update(principal=principal, cred=kind)
        if need is None:
            rec.update(status=404, reason="no such endpoint")
        elif need not in scopes:
            rec.update(status=403, reason=f"missing scope {need}")
        else:
            status, obj = handle_api(method, path, body, principal)
            rec.update(status=status)
            common.append_jsonl(os.path.join(OUT, "audit.jsonl"), rec)
            return self.reply(status, obj)
        common.append_jsonl(os.path.join(OUT, "audit.jsonl"), rec)
        return self.reply(rec["status"], {"error": rec["reason"]})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


class Admin(BaseHTTPRequestHandler):
    """Only the harness calls this port: add the late ticket, rotate, revoke, block, and take one
    permission away from an agent and give it back."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(n) or b"{}")
        out = {}
        with LOCK:
            if self.path == "/add-ticket":
                STATE["tickets"][req["id"]] = req
            elif self.path == "/close-ticket":
                STATE["tickets"].pop(req["id"], None)
            elif self.path == "/rotate-shared":     # shared-key: replace the one key everyone uses
                for k in STATE["keys"].values():
                    k["revoked"] = True
                k = new_key("shared")
                STATE["keys"][k] = {"principal": "support-bot", "scopes": common.ALL_SCOPES, "revoked": False}
                out = {"new_key_issued": True}
            elif self.path == "/revoke-key":        # own-key-*: revoke one agent's key
                for k in STATE["keys"].values():
                    if k["principal"] == req["principal"]:
                        k["revoked"] = True
            elif self.path == "/block-agent":       # tokens: block one agent identity
                STATE["blocked"].add(req["agent"])
            elif self.path in ("/remove-scope", "/restore-scope"):
                # One permission, from wherever this setup keeps the agent's permissions: its own key's
                # record, the one shared key (so from all 3 agents at once), and the login server's policy.
                for k in STATE["keys"].values():
                    if k["principal"] in (req["agent"], "support-bot"):
                        k["scopes"] = [x for x in k["scopes"] if x != req["scope"]]
                        if self.path == "/restore-scope":
                            k["scopes"].append(req["scope"])
                pol = STATE["policy"][req["agent"]]
                STATE["policy"][req["agent"]] = [x for x in pol if x != req["scope"]]
                if self.path == "/restore-scope":
                    STATE["policy"][req["agent"]].append(req["scope"])
            elif self.path == "/scope-check":
                STATE["scope_check"] = req["mode"]
            elif self.path == "/hand-out-keys":     # after a rotation: give every agent a key that still works
                path = os.path.join(OUT, "state", "issued_keys.json")
                with open(path) as f:
                    issued = json.load(f)
                for a in issued:
                    live = [k for k, v in STATE["keys"].items()
                            if not v["revoked"] and v["principal"] in (a, "support-bot")]
                    if live:
                        issued[a] = live[-1]
                with open(path, "w") as f:
                    json.dump(issued, f)
        common.append_jsonl(os.path.join(OUT, "admin.jsonl"), {"t": common.now(), "action": self.path, **req})
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main(setup, out):
    global SETUP, OUT
    SETUP, OUT = setup, out
    make_keys()
    api = ThreadingHTTPServer(("127.0.0.1", 8080), Api)
    adm = ThreadingHTTPServer(("127.0.0.1", 8081), Admin)
    threading.Thread(target=adm.serve_forever, daemon=True).start()
    open(os.path.join(OUT, "state", "company.ready"), "w").close()
    api.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in common.SETUPS:
        sys.exit("usage: company.py SETUP OUT_DIR")
    main(sys.argv[1], sys.argv[2])
