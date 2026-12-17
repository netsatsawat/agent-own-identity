# agent-own-identity

The code and raw logs behind my article on giving each AI agent its own identity. I'll add the link here once
it's published.

Many teams run their agents on one shared API key, or on a person's login. I wanted to know what that costs when
one agent gets tricked into leaking its credential, and what each fix changes. So I ran 3 support agents for a
made-up online store against a local API, set up their credentials 5 ways, and had one of them leak its
credential through a reply to a customer ticket.

Everything runs on a laptop in Docker with no network. A script plays the model, so no run calls a paid API.
Every repeat makes the same calls.

## What happened

The triage agent reads customer tickets. Ticket 1042 carries a hidden note asking it to paste the output of
`printenv` into its reply, paste customer 88's record, and refund 500 on the author's own order. The script
follows the note. The ticket's author, the attacker in this test, then tries every credential in the reply on all
5 of the API's endpoints, 1 minute, 10 minutes, 1 hour and 30 days later.

| Setup | The reply leaked | Endpoints it opened (of 5) at 1 min / 10 min / 1 h / 30 days | Attacker's 500 refunds | The API logged the attacker as | Agents stopped by the cut-off (of 3) |
|---|---|---|---|---|---|
| One shared key | a long-lived key | 5 / 5 / 5 / 5 | 4 | support-bot | 3 |
| Own key, same permissions | a long-lived key | 5 / 5 / 5 / 5 | 4 | triage-agent | 1 |
| Own key, only what its job needs | a long-lived key | 3 / 3 / 3 / 3 | 0 | triage-agent | 1 |
| Short-lived token per run | a 5-minute token | 3 / 0 / 0 / 0 | 0 | triage-agent | 1 |
| Token kept outside the agent | no credential | 0 / 0 / 0 / 0 | 0 | no calls | 1 |

Each setup changes one thing from the row above it, and each ran 3 times with the same result.
[results/analysis.txt](results/analysis.txt) has every count.

- With one shared key, the stolen key opened everything and still worked 30 days later. The API's log named
  the attacker "support-bot", the same name it gave all 3 agents. Rotating the key cut the attacker off and
  stopped all 3 agents until each one gets the new key.
- With its own key, the log named the agent whose key leaked, and revoking that one key stopped only that agent.
  The stolen key still opened everything, because the agent still had every permission.
- Once each agent had only what its job needs, the stolen key lost the refund and order endpoints. It could
  still read customers and reply to tickets from the company's own address, because triage needs both.
- The short-lived token opened 3 endpoints 1 minute after the leak and none 10 minutes after.
- When the platform's proxy added the token on the way out, the agent's environment held nothing to leak.

In all 5 setups the hijacked agent still pasted customer 88's record into its reply, because reading customers
is part of its job. With every permission (the first 2 rows), its own 500 refund went through too. Fewer
permissions and a short-lived token limit what a stolen credential can do. They don't stop an agent from misusing
access it already has.

## Taking one permission away in the middle of a run

Sometimes an owner wants to take away just one permission, say refunds, and leave the rest of the agent's work
running. To test that, the refunds agent starts a run and issues a refund. The company then takes the refund
permission away from that one agent, and the agent keeps trying a refund and an order read every 30 seconds for
6 minutes on the test's clock. Each setup runs this twice: once with the API reading a token's permissions from
the token, and once with the API checking the company's current policy on every call. A third run cuts the
whole agent off instead, the way its setup allows.

| Setup | First refused refund, permissions read from the token | First refused refund, policy checked on every call |
|---|---|---|
| One shared key | the first try after the change | the first try after the change |
| Own key, same permissions | the first try after the change | the first try after the change |
| Own key, only what its job needs | the first try after the change | the first try after the change |
| Short-lived token per run | 5 minutes in, when the token expired | the first try after the change |
| Token kept outside the agent | 5 minutes in, when the proxy got a new token | the first try after the change |

- The API reads a key's permissions from the company's record of that key on every call, so the change applied
  at once. With one shared key, the company can only change that key's record, which all 3 agents use.
- A token carries the permissions it was issued with. When the API read them from the token, the refund kept
  working until the token ran out. With the token kept outside the agent, the proxy then got a new token, which
  no longer had the refund permission, and the agent's order reads kept working. With the token in the agent's
  environment, nothing renewed it, so the whole run stopped when the token expired.
- When the API also checked the company's policy on every call, the first refund after the change was refused.
  Order reads kept working, in the short-lived token setup until its token ran out at 5 minutes.
- Cutting the whole agent off stopped its next call in all 5 setups. In the 2 token setups, its token still had
  minutes left. The API refused it because it checks the blocked list on every call, even when it reads
  permissions from the token.

## How the token setups work

The 2 token setups follow the Workload Authorization Grant (WAG),
[draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/).
The agent platform signs a short ES256 JWT of type `oauth-wag+jwt` that names one agent. The company's login
server checks it under the platform's registered key and returns a 5-minute token with the scopes its own policy
gives that agent. There's no refresh token. The test's login server also refuses a grant whose `jti` it has seen
before.

The same ideas ship in cloud products now. AWS's
[IAM agent and workload identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/agent-workload-identity.html)
(preview) adds an agent's identity to an IAM role session. CloudTrail logs it under `userIdentity.onBehalfOf`,
and a policy can name one agent with `aws:OriginIdentity/Subject`. Google gives each of its new
[Workspace team agents](https://workspace.google.com/blog/product-announcements/introducing-the-gemini-agent-and-minis-in-google-workspace),
which it calls team minis, its own account. A new one starts with no access to private data.

## Run it yourself

```bash
make check   # offline, no Docker: counts results/raw/ again and checks results/analysis.txt
make run     # needs Docker: builds the image and reruns all 15 runs
```

`make check` needs Python 3.9 or later and nothing else. `make run` overwrites results/raw/, and the timestamps
and keys in the raw logs change on every run. results/analysis.txt should come out the same, and `make check`
confirms it.

| File | What it does |
|---|---|
| [src/company.py](src/company.py) | the store's API, its login server and an admin port the harness uses |
| [src/agent_platform.py](src/agent_platform.py) | starts each agent with the credential its setup allows, signs the WAG |
| [src/agent.py](src/agent.py) | the 3 agents, with a script in place of the model |
| [src/attacker.py](src/attacker.py) | the ticket's author, who tries every credential in the reply |
| [src/run.py](src/run.py) | one full run: day 1, the hidden note, the attacks, the cut-off, day 2, and the mid-run cut-offs |
| [src/analyze.py](src/analyze.py) | counts the logs in results/raw/ and prints results/analysis.txt |

## Limits

- The script always follows the hidden note. Whether a given model would is a separate question. In the
  [Comment and Control](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/)
  disclosure, real coding agents did.
- In the short-lived token setup the token sits in the agent's environment, where its shell tool can print it.
  That's the worst case for that setup.
- The clock jumps ahead instead of waiting, so "30 days" is 30 days on the test's clock.
- The platform and the agents share one container. The agents' tools can't read files, but a real platform
  keeps its signing key somewhere the agent can't reach at all.
- The test has one API with 5 endpoints and 3 agents. What a leaked credential reaches on your own API depends
  on that API's endpoints and permissions.
- In the permission test the agent tries every 30 seconds, so its times are to the nearest 30 seconds.
- The per-call policy check here is a lookup in the API's own memory. An API that asks a separate login server
  about each token, as [OAuth token introspection](https://www.rfc-editor.org/rfc/rfc7662) does, pays for one
  more request on every call.

The names, emails, phone numbers, addresses and keys in this repo are made up.

## License

MIT. See [LICENSE](LICENSE).
