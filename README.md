# Agentic Risk Accelerator

Vulnerability scanners say what is weak. Detection rules say who is attacking. This proof of concept joins the two, so a flaw on a server whose credentials are already stolen is fixed before a higher-scoring flaw on an isolated box.

It takes sample exports in the style of Qualys, Tenable, Wiz, Prisma Cloud, Burp Suite and AWS Security Hub (GuardDuty, Inspector, Macie, Config), plus AWS CloudTrail and web logs, and produces one P1 to P4 backlog with a reason for every decision. An LLM can draft the incident triage, but it cannot set severity, invent evidence or approve an action.

> **Provenance.** Personal lab project, built in December 2026 after an interview discussion of these topics, with substantial help from an AI coding assistant. It is not client or employer work and contains no employer data. The attack data and most detection rules come from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) at commit `9091cd1` (MIT, see `THIRD_PARTY_LICENSE`). Scanner, cloud finding, web log, asset and crypto data are synthetic.

```mermaid
flowchart LR
  CT[CloudTrail] --> D[Sigma rules + behaviour checks] --> S[Scored sessions] --> C[Campaigns]
  W[Web logs] --> A[ARTEX rules] --> R
  H[GuardDuty] --> R
  Q[Qualys / Tenable / Wiz / Prisma / Burp / Inspector / Config] --> N[Merge by resource ID + CVE]
  I[CMDB + AWS + Azure inventory] --> N
  M[Macie: sensitive data] --> N
  C -->|asset compromised or targeted| R[OPA Rego: P1 to P4]
  N --> R --> B[Backlog + report]
  C --> L[LLM triage] --> G[Evidence check] --> K[Cedar: may the agent do this?] --> B
```

## Run it

Needs Python 3.11+ and [OPA](https://github.com/open-policy-agent/opa/releases).

- **Mac:** `brew install opa`
- **Windows:** download `opa_windows_amd64.exe`, rename it `opa.exe`, then in PowerShell run `$env:OPA_BIN="C:\path\to\opa.exe"`
- **Linux:** download `opa_linux_amd64_static`, rename it `opa`, run `chmod +x opa`, and put it on your PATH

```bash
pip install -e ".[dev]"
risk-accel run         # writes out/report.html, backlog.json and triage.json
risk-accel evaluate    # measures detection against the labelled data
pytest
opa test policy        # needs opa on your PATH
```

On Windows, `./scripts/Invoke-RiskAccelerator.ps1 -Priority P1,P2` runs it and writes a CSV for a ticketing tool.

No cloud account or API key is needed. To use a real model: `pip install -e ".[aws]"`, set `BEDROCK_MODEL_ID`, then `risk-accel run --provider bedrock`.

## What it shows

| Finding | CVSS | Priority | Why |
|---|---|---|---|
| HTTP/2 Rapid Reset on the banking site | 7.5 | **P1** | Known-exploited, internet-exposed |
| Dirty Pipe on an internal batch server | 7.8 | **P1** | An attacker is already using that server's credentials |
| Polkit flaw on an internal wiki | 7.8 | **P1** | GuardDuty sees it talking to a command and control server |
| SQL injection on a test shop | 7.5 est. | **P2** | Found by Burp, and ARTEX probes are in its web log |
| Public access allowed on a storage bucket | 7.5 est. | **P2** | Macie found financial data in it |
| curl overflow on an isolated dev box | 9.8 | **P4** | VPR 6.7, not exposed, no attack evidence |

## How well detection works

Measured on 4,950 labelled CloudTrail events from one real, anonymised intrusion. A session is one identity's activity until it goes quiet for 12 hours.

| | Result |
|---|---|
| Signals reduced to serious campaigns | 4,639 to 1 (there was one intrusion) |
| Hostile events inside that campaign | 94%, with no benign session pulled in |
| Hostile identities inside it | 16 of 34; most of the rest made only a few calls |
| First high alert | 2.2 minutes after the first use of a stolen credential |
| Sessions, alerting at **high** | 100% precision, 44% recall, 92% of hostile events |
| Sessions, alerting at **medium** | 98% precision, 79% recall, 97% of hostile events; the false alarm is an incident responder |

An attacker who adapts, still alerting at high:

| Change | Hostile events covered |
|---|---|
| Browser user agent, or no telltale comments | 92% |
| New IP for every call | 90% |
| 20 times slower | 87% |
| All of the above | 83% |
| **One call per identity every 13 hours** | **40%** (10% before the 30-day identity memory was added) |

**Read these numbers with care.** Many of the upstream rules were written from this same intrusion, so this is an in-sample result and will be lower elsewhere. The scoring weights are judgement calls, and the identity memory was adjusted after seeing a false alarm in this data. The benign side is about a thousand events, too few to estimate a production false-positive rate.

## Design choices

- **Severity is an input, not the answer.** `policy/priority.rego` holds every priority rule in one reviewable, tested file. An asset missing from the cloud inventory becomes P2 "validate", never quietly low.
- **Labels are not scores.** Tools that only say "High" get a nominal number marked `est.`, and a real score always replaces it.
- **Assets join on resource ID, never IP.** IPs get reused. The cloud API wins on technical facts, the CMDB on business facts, and disagreements are listed in the report.
- **A noisy rule cannot buy severity.** Each distinct signal scores once per session.
- **Slow attackers add up.** An identity's distinct signals are remembered for 30 days. A routine low-level error alone cannot trigger that memory.
- **The model is assumed hostile.** Attackers write parts of the logs, so log text is escaped and flagged when it looks like instructions. Claims must cite real event IDs. Tests run a hijacked model that tries to close the case and invent evidence.
- **The model proposes, Cedar decides.** Notes and tickets are allowed. Containment needs a named human approval, and in production it is always a person's action. Cedar sees one request at a time; `agent-governance/` adds a Dogwood policy for sequences: approval within the hour, withdrawable, two isolations at most.
- **Post-quantum order follows data lifetime.** A 25-year health archive on RSA key exchange comes before one-time codes, because recorded traffic can be decrypted later. Signatures come second: a forger needs the quantum computer at the time of use.

## Limits

- Scanner files are simplified, synthetic shapes, not full vendor schemas. There are no live calls to any scanner or to Security Hub.
- ARTEX is detected, not run. The rules find its default markers, which an operator can change; the behaviour checks are the backstop.
- The Dogwood policy is tested by replay only and is not enforced in the pipeline.
- `risk.live_inventory` is tested against a mocked AWS only and is not wired into the CLI. A public IP is a rough proxy for exposure.
- Not yet run: the Bedrock provider against a live model, the exported SPL and KQL in a live Splunk or Sentinel, the Azure Resource Graph query in a live tenant, the AgentCore tool behind a real gateway, AWS Greenlight, the Docker build, `tofu validate`, the CI workflow, and the power inside Kiro.
- Nothing executes the proposed actions. The output is a decision, not a change.
- One upstream correlation type (`temporal`, one Bedrock rule) is not supported.

## Where things are

| Path | What |
|---|---|
| `src/risk_accelerator/` | `detect`, `incidents`, `risk`, `triage`, `evaluate`, `report` |
| `policy/` | Rego priorities with tests, Cedar agent permissions |
| `rules/upstream/` | ThreatDefence rules, unmodified |
| `rules/artex/` | ThreatDefence ARTEX rules for web logs and CloudTrail, unmodified |
| `agent-governance/` | Dogwood policy with a replay test, AgentCore read-only tools, source document for Greenlight |
| `THREAT_MODEL.md` | Risks to this tool itself, mapped to the OWASP LLM Top 10 |
| `scripts/`, `queries/` | PowerShell runner, Azure Resource Graph query |
| `rules/own/`, `rules/siem/` | Honeytoken and stolen-instance-credential rules; converted to SPL and KQL in `exports/` |
| `config/scoring.yaml` | Every weight and threshold |
| `infra/` | Read-only AWS role for a sandbox account |
| `AGENTS.md` | Rules for coding agents such as Cursor, Copilot and Kiro |
| `kiro-power/` | Lets Kiro use the tool with the same guardrails |
