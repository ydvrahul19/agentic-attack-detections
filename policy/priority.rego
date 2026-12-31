# Remediation priority. Severity (CVSS/VPR) is one input; exposure, business value and live attack evidence decide.
package risk

import rego.v1

sla_days := {"P1": 1, "P2": 7, "P3": 30, "P4": 90}

severity := input.finding.vpr if input.finding.vpr != null

else := input.finding.cvss

severe if severity >= 7

exposed if input.asset.internet_exposed == true

valuable if input.asset.criticality in {"high", "critical"}

valuable if input.asset.sensitive_data == true

exploited if input.finding.known_exploited == true

under_attack if input.threat.state in {"compromised", "targeted"}

unknown_asset if input.asset.matched == false

p1 contains "asset is already compromised" if {
	input.threat.state == "compromised"
	severe
}

p1 contains "known-exploited flaw on an internet-exposed asset" if {
	exposed
	exploited
	severe
}

p1 contains "severe flaw on an exposed, business-critical asset" if {
	exposed
	valuable
	severe
}

p2 contains "minor flaw, but the asset is under attack" if {
	under_attack
	not severe
}

p2 contains "severe flaw on an asset an attacker is targeting" if {
	input.threat.state == "targeted"
	severe
}

p2 contains "severe flaw on an internet-exposed asset" if {
	exposed
	severe
}

p2 contains "severe weakness on an asset holding sensitive data" if {
	input.asset.sensitive_data == true
	severe
}

p2 contains "known-exploited flaw on an internal asset" if {
	not exposed
	exploited
	severe
}

# An unmatched asset is a question, not a low risk.
p2 contains "asset not found in the cloud inventory: validate before trusting any score" if unknown_asset

p3 contains "severe flaw, but internal with no exploitation evidence" if severe

priority := "P1" if count(p1) > 0

else := "P2" if count(p2) > 0

else := "P3" if count(p3) > 0

else := "P4"

reasons := p1 if priority == "P1"

else := p2 if priority == "P2"

else := p3 if priority == "P3"

else := {"threat-adjusted severity below 7, with no attack evidence on the asset"}

decision := {"priority": priority, "sla_days": sla_days[priority], "reasons": sort([r | some r in reasons])}

# Batch entry point: one OPA call for the whole backlog.
decisions := [d | some item in input.items; d := decision with input as item]
