# Threat model

What could go wrong with this tool itself, and what stops it. IDs refer to the OWASP Top 10 for LLM Applications (2025).

| Threat | How it would happen | Control | Left over |
|---|---|---|---|
| Prompt injection (LLM01) | Attacker puts instructions in a user agent or comment | Log text is escaped, cut short and flagged; severity is computed before the model runs | Misleading wording inside a claim that cites a real event |
| Improper output handling (LLM05) | Model returns HTML or an invented action | Fixed action list, target must be in evidence, report autoescapes | |
| Excessive agency (LLM06) | Agent isolates production | Cedar denies by default; no tool here changes anything; AgentCore tools are read-only | Someone wires in a real action without the policy check |
| Misinformation (LLM09) | Model invents evidence | Every claim must cite an event ID from the evidence | The cited event may not support the claim: a person must read it |
| Sensitive information disclosure (LLM02) | Log data goes to a model provider | Offline by default; Bedrock is opt-in; the IAM role allows one model | Names and IPs are sent when Bedrock is used |
| Approval replay or flooding | Old or many approvals are used to isolate a fleet | Dogwood: one hour, same target, withdrawable, two per hour | Not enforced in the pipeline yet |
| Malicious scanner file | XML entity attack in a Burp export | `defusedxml` | Very large files are not limited |
| Detection evasion | Attacker slows down or rotates IPs | 30-day identity memory; measured in `risk-accel evaluate` | 60% of events missed at one call per 13 hours |
| Poisoned inventory | Stale CMDB hides an exposed server | Cloud data wins; mismatches are reported; unknown assets are P2 | |
