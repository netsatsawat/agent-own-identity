"""The agent platform: it starts each agent run and decides what credential the agent gets.

  shared-key, own-key-*  the key the company issued sits in the agent's environment as STORE_API_KEY,
                         the way most agents get a key today
  short-token            the platform signs a WAG for this one agent and run, swaps it at the login
                         server for a 5-minute token, and puts only that token in STORE_TOKEN
  token-outside          the same swap, but the platform keeps the token. The agent talks to a proxy
                         the platform runs, and the proxy adds the token. The agent's environment holds
                         no credential at all.

The platform's own signing key never enters an agent's environment.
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
    """token-outside: forwards the agent's calls to the API and adds the token on the way out."""
    def __init__(self, token, agent):
        self.token, self.agent = token, agent
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def fwd(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else None
                headers = {"Content-Type": "application/json", "User-Agent": self.headers.get("User-Agent", "")}
                if outer.token:
                    headers["Authorization"] = "Bearer " + outer.token
                req = urllib.request.Request(common.STORE + self.path, data=body, method=method, headers=headers)
                try:
                    with urllib.request.urlopen(req) as r:
                        status, data = r.status, r.read()
                except urllib.error.HTTPError as e:
                    status, data = e.code, e.read()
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

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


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
