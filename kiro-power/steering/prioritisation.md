# Changing how priorities work

1. The rules are in `policy/priority.rego`. Add a failing case to `policy/priority_test.rego` first.
2. Run `opa test policy`, then `pytest -q`.
3. Run `risk-accel run` and list every finding whose priority moved, with the old and new value.
4. A change that lowers the priority of a compromised or unknown asset needs a person's review.
