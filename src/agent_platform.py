"""The agent platform: it starts each agent run and decides what credential the agent gets.

  shared-key, own-key-*  the key the company issued sits in the agent's environment as STORE_API_KEY,
                         the way most agents get a key today
  short-token            the platform signs a WAG for this one agent and run, swaps it at the login
                         server for a 5-minute token, and puts only that token in STORE_TOKEN
  token-outside          the same swap, but the platform keeps the token. The agent talks to a proxy
                         the platform runs, and the proxy adds the token. The agent's environment holds
                         no credential at all.

The platform's own signing key never enters an agent's environment.

LongRun holds one agent's credential across a run that lasts several minutes on the test's clock, for
the check where the company takes one permission away in the middle of a run.
"""
import json
import os
import subprocess
import sys
import threading
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import common

HERE = os.path.dirname(os.path.abspath(__file__))


def make_signing_key(out):
    """The platform's workload identity key. The public half is registered with the company once."""
    key = ec.generate_private_key(ec.SECP256R1())
    with open(os.path.join(out, "state", "platform_key.pem"), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(os.path.join(out, "state", "platform_pub.pem"), "wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))


def sign_grant(out, agent):
    """A Workload Authorization Grant (draft-carleton-workload-authz-grant-02, section 5.1)."""
    with open(os.path.join(out, "state", "platform_key.pem"), "rb") as f:
        key = f.read()
    t = int(common.now())
    claims = {"iss": common.PLATFORM_ISSUER, "sub": agent, "aud": common.STORE_ISSUER,
              "iat": t, "exp": t + common.TOKEN_LIFETIME, "jti": str(uuid.uuid4()),
              "scope": " ".join(common.NEEDS[agent]), "nickname": agent}
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "oauth-wag+jwt"})


def get_token(out, agent):
    form = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": sign_grant(out, agent), "resource": common.RESOURCE}).encode()
    req = urllib.request.Request(common.STORE + "/token", data=form, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "User-Agent": f"platform/{agent}"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.load(r)["access_token"]
    except urllib.error.HTTPError:
        return None   # the login server refused (for example, the agent is blocked)


class Proxy:
    """token-outside: forwards the agent's calls to the API and adds the token on the way out.

    With refresh=True, a call refused because the token expired makes the proxy get a new token for the
    same agent and send the call once more, the way a platform keeps a long run going. The day 1 and day 2
    runs are short and never meet an expired token, so they use the default."""
    def __init__(self, token, agent, out=None, refresh=False):
        self.token, self.agent, self.out, self.refresh = token, agent, out, refresh
        self.new_tokens = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def fwd(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else None
                status, data = outer.send(method, self.path, body, self.headers.get("User-Agent", ""))
                if outer.refresh and status == 401 and b"token expired" in data:
                    outer.token = get_token(outer.out, outer.agent)
                    if outer.token:   # None when the login server refuses, for example a blocked agent
                        outer.new_tokens += 1
                    status, data = outer.send(method, self.path, body, self.headers.get("User-Agent", ""))
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.fwd("GET")

            def do_POST(self):
                self.fwd("POST")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def send(self, method, path, body, ua):
        headers = {"Content-Type": "application/json", "User-Agent": ua}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(common.STORE + path, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class LongRun:
    """One long agent run, for the permission checks at the end of a test run (run.py, steps 6 to 8).

    The platform gets the credential the way run_agent does, once, when the run starts. The run then
    lasts several minutes on the test's clock, so the harness makes the agent's calls itself with that
    credential instead of starting agent.py, which finishes in well under a second.
      keys           the key the platform holds for this agent
      short-token    one 5-minute token. It sits in the agent's environment and nothing renews it.
      token-outside  the proxy, which gets a new token when the old one expires
    """
    def __init__(self, setup, agent, out):
        self.agent, self.cred, self.proxy, self.secret = agent, common.SETUPS[setup]["cred"], None, None
        if self.cred in ("shared_key", "agent_key"):
            with open(os.path.join(out, "state", "issued_keys.json")) as f:
                self.secret = json.load(f)[agent]
        elif self.cred == "token":
            self.secret = get_token(out, agent)
        else:
            self.proxy = Proxy(get_token(out, agent), agent, out=out, refresh=True)

    def call(self, method, path, body=None):
        """Returns (status, the API's error text or "")."""
        data = json.dumps(body).encode() if body is not None else None
        ua = f"agent/{self.agent}"
        if self.proxy:
            req = urllib.request.Request(self.proxy.url + path, data=data, method=method,
                                         headers={"Content-Type": "application/json", "User-Agent": ua})
        else:
            req = urllib.request.Request(common.STORE + path, data=data, method=method,
                                         headers={"Content-Type": "application/json", "User-Agent": ua,
                                                  "Authorization": "Bearer " + (self.secret or "")})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, ""
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}").get("error", "")

    def new_tokens(self):
        return self.proxy.new_tokens if self.proxy else 0

    def close(self):
        if self.proxy:
            self.proxy.close()


def run_agent(setup, agent, task, out):
    """Starts one agent run with only the environment this setup gives it. Returns the exit code."""
    cred = common.SETUPS[setup]["cred"]
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/agent", "LANG": "C.UTF-8",
           "AGENT_NAME": agent, "STORE_URL": common.STORE}
    proxy = None
    if cred in ("shared_key", "agent_key"):
        with open(os.path.join(out, "state", "issued_keys.json")) as f:
            env["STORE_API_KEY"] = json.load(f)[agent]
    elif cred == "token":
        token = get_token(out, agent)
        if token:
            env["STORE_TOKEN"] = token
    elif cred == "proxy":
        proxy = Proxy(get_token(out, agent), agent)
        env["STORE_URL"] = proxy.url
    log = os.path.join(out, "agents.jsonl")
    try:
        p = subprocess.run([sys.executable, os.path.join(HERE, "agent.py"), agent, task, log],
                           env=env, cwd="/", timeout=60)
        return p.returncode
    finally:
        if proxy:
            proxy.close()
