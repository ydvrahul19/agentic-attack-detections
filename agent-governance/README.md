# Governing the triage agent

Three layers, each doing what the one before cannot.

| Layer | File | Question it answers | Status |
|---|---|---|---|
| Cedar | `../policy/agent_actions.cedar` | May the agent do this action, now? | Enforced in the pipeline, tested |
| Dogwood | `containment.dw` | Is it still allowed given what already happened? | Replayed against `trace.log` with the reference CLI |
| AgentCore | `agentcore_tool.py`, `tools.json` | Which tools can an agent reach at all? | Unit tested, not deployed |

`greenlight-source.md` is the plain-language version of the rules. AWS Greenlight drafts and verifies Dogwood policies from documents like this. It has not been run on this project.

```bash
dogwood validate containment.dw --policy-schema schema.cedarschema --event-schema events.dwschema
dogwood replay containment.dw --policy-schema schema.cedarschema --event-schema events.dwschema --trace trace.log
```

The CLI builds from source: https://github.com/dogwood-policy/dogwood (release 1.1.x, `cargo build --release`). Its README says it is a reference interpreter, not for production.

The output should equal `expected-verdicts.txt`.

**Why there is a custom event schema.** Dogwood's default one gives each caller only its own history. The first version of this policy denied everything, because the agent could not see a person's approval. `events.dwschema` shares history across the case and matches on the target instead. Check how AgentCore scopes sessions before deploying this there.
