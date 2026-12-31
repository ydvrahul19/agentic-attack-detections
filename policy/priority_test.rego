package risk_test

import rego.v1

import data.risk

base := {
	"finding": {"cvss": 7.5, "vpr": null, "known_exploited": false},
	"asset": {"matched": true, "internet_exposed": false, "criticality": "low"},
	"threat": {"state": "none"},
}

with_(patch) := object.union(base, patch)

test_exposed_bank_app_at_7_5_beats_isolated_dev_box_at_9_8 if {
	bank := with_({"asset": {"internet_exposed": true, "criticality": "critical"}})
	dev := with_({"finding": {"cvss": 9.8}})
	risk.priority == "P1" with input as bank
	risk.priority == "P3" with input as dev
}

test_vpr_overrides_cvss if {
	risk.priority == "P4" with input as with_({"finding": {"cvss": 9.1, "vpr": 3.2}})
}

test_compromised_asset_is_p1 if {
	risk.priority == "P1" with input as with_({"threat": {"state": "compromised"}})
}

test_targeted_asset_moves_up_even_when_flaw_is_minor if {
	risk.priority == "P2" with input as with_({"threat": {"state": "targeted"}, "finding": {"cvss": 4}})
}

test_sensitive_data_raises_priority if {
	risk.priority == "P2" with input as with_({"asset": {"sensitive_data": true}})
}

test_unknown_asset_is_never_quietly_low if {
	risk.priority == "P2" with input as with_({"asset": {"matched": false}, "finding": {"cvss": 2}})
}
