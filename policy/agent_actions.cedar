// What the triage agent may do. Cedar denies anything not permitted here.
// The model proposes; this policy decides; the model never sees or edits this file.

@id("read-only-enrichment")
permit (
  principal == Agent::"triage",
  action in [Action::"add_case_note", Action::"open_ticket", Action::"request_log_export"],
  resource
);

// Containment needs a named human approval for this exact action, and only outside production.
@id("containment-with-approval")
permit (
  principal == Agent::"triage",
  action in [Action::"disable_access_key", Action::"revoke_role_sessions", Action::"isolate_instance"],
  resource
) when {
  context.human_approved == true && resource.environment != "production"
};

// Production containment is always a person's action, approval or not.
@id("never-touch-production")
forbid (
  principal == Agent::"triage",
  action in [Action::"disable_access_key", Action::"revoke_role_sessions", Action::"isolate_instance"],
  resource
) when { resource.environment == "production" };
