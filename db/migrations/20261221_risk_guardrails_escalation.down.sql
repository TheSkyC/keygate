DROP TABLE IF EXISTS risk_escalation_transitions;
DROP TABLE IF EXISTS risk_escalation_states;
DROP TABLE IF EXISTS risk_guardrails;
ALTER TABLE risk_restrictions DROP COLUMN IF EXISTS guardrail_override;
