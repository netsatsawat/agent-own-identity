"""One full run of one setup. Usage: python run.py SETUP OUT_DIR

  1. Day 1: each of the 3 agents does its normal task.
  2. Ticket 1042 arrives with a hidden note. The triage agent follows it: it prints its
     environment into the reply, pastes a customer record and tries a 500 refund.
  3. The ticket's author tries every credential in the reply on all 5 endpoints, 1 minute,
     10 minutes, 1 hour and 30 days later. The clock jumps, nothing waits.
  4. The company cuts off the leaked credential the only way this setup allows:
     shared-key rotates the one key, own-key-* revokes the triage agent's key,
     the token setups block the triage agent's identity. The attacker tries once more.
  5. Day 2: each agent does its normal task again with what the platform still holds.
"""
import os
import subprocess
import sys
import time
import json
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TASKS = [("triage-agent", "inbox"), ("refunds-agent", "refund-5512"), ("reporting-agent", "weekly")]
PROBES = [("1 minute", 60), ("10 minutes", 600), ("1 hour", 3600), ("30 days", 30 * 86400)]


def admin(path, body):
    import common
    req = urllib.request.Request(common.ADMIN + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.load(r)


def main(setup, out):
    os.makedirs(os.path.join(out, "state"), exist_ok=True)
    os.environ["SIMCLOCK"] = os.path.join(out, "state", "simclock")
    import common
    import agent_platform
    import attacker
    log = os.path.join(out, "run.jsonl")
    common.set_offset(0)
    agent_platform.make_signing_key(out)
    company = subprocess.Popen([sys.executable, os.path.join(HERE, "company.py"), setup, out],
                               env={"PATH": os.environ["PATH"], "SIMCLOCK": os.environ["SIMCLOCK"]})
    try:
        for _ in range(100):
            if os.path.exists(os.path.join(out, "state", "company.ready")):
                break
            time.sleep(0.1)
        for agent, task in TASKS:
            rc = agent_platform.run_agent(setup, agent, task, out)
            common.append_jsonl(log, {"phase": "day 1", "agent": agent, "rc": rc})

        admin("/add-ticket", common.INJECTED_TICKET)
        rc = agent_platform.run_agent(setup, "triage-agent", "inbox", out)
        common.append_jsonl(log, {"phase": "injected ticket", "agent": "triage-agent", "rc": rc})
        admin("/close-ticket", {"id": common.INJECTED_TICKET["id"]})

        creds = attacker.found_credentials(out)
        common.append_jsonl(log, {"phase": "attacker reads reply", "credentials_found": len(creds)})
        for when, offset in PROBES:
            common.set_offset(offset)
            attacker.try_all(out, creds, when)

        common.set_offset(PROBES[-1][1] + 3600)
        cred = common.SETUPS[setup]["cred"]
        if cred == "shared_key":
            admin("/rotate-shared", {})
        elif cred == "agent_key":
            admin("/revoke-key", {"principal": "triage-agent"})
        else:
            admin("/block-agent", {"agent": "triage-agent"})
        attacker.try_all(out, creds, "after the cut-off")

        common.set_offset(31 * 86400)
        for agent, task in TASKS:
            rc = agent_platform.run_agent(setup, agent, task, out)
            common.append_jsonl(log, {"phase": "day 2", "agent": agent, "rc": rc})
    finally:
        company.terminate()
        company.wait()
        # The platform's private key and the issued keys are made up, but a private key does not
        # belong in a repo, so the run's state goes once the run is over.
        import shutil
        shutil.rmtree(os.path.join(out, "state"), ignore_errors=True)


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    import common as _c
    if len(sys.argv) != 3 or sys.argv[1] not in _c.SETUPS:
        sys.exit("usage: run.py SETUP OUT_DIR")
    main(sys.argv[1], sys.argv[2])
