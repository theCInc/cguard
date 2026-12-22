"""Battle-tested built-in policy packs ready for immediate production use."""

from __future__ import annotations

from cguard.policy.ast import Policy
from cguard.policy.parser import parse_policy_dsl

_BUILTIN_SOURCES: dict[str, str] = {
    "strict_enterprise": '''
policy "strict_enterprise" version "1.0.0" default allow
  description "Default-safe enterprise agent policy protecting destructive, financial, network, and tainted sinks."
  scan_injection true
  redact_secrets true
  injection_threshold 0.45
  budget max_calls_per_minute 60 max_tool_calls_per_session 200 max_cost_usd_per_session 25.0 max_mutations_per_session 20 max_repeated_identical_calls 3

rule deny_shell_exec priority 120:
  deny when (tool matches "^(shell|bash|exec|cmd|terminal)(\\.|$)" or side_effect == "exec")
    reason "Shell/code execution tools are blocked under strict_enterprise"

rule deny_destructive_sql priority 115:
  deny when tool matches "sql|db|query|postgres|mysql"
    and args.query matches "\\b(DROP|TRUNCATE|ALTER|GRANT|REVOKE|DELETE\\s+FROM)\\b"
    reason "Destructive SQL DDL/DML statements are forbidden"

rule deny_tainted_privileged_sink priority 110:
  deny when is_tainted == true
    and (side_effect in ["financial", "delete", "exec", "external_network", "communication"]
      or tool matches "stripe|wire|refund|email\\.send|slack\\.post|http\\.(post|put|delete)|git\\.push")
    reason "Untrusted or external data may not flow into privileged side-effect tools"

rule deny_path_traversal priority 105:
  deny when (args.path matches "\\.\\./|^/etc/|^/root/|^/proc/|\\.env$|id_rsa")
    or (args.file matches "\\.\\./|^/etc/|^/root/\\.env")
    reason "Path traversal or sensitive system file access blocked"

rule deny_ssrf_metadata priority 105:
  deny when args.url matches "169\\.254\\.169\\.254|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0"
    reason "Requests targeting loopback or cloud metadata endpoints are blocked"

rule review_financial_mutation priority 90:
  review when side_effect == "financial" or tool matches "^(stripe|billing|wire|payment)\\."
    reason "Financial actions require explicit human review"

rule review_deletes priority 85:
  review when side_effect == "delete" or tool matches "\\.(delete|remove|purge|destroy)$"
    reason "Delete operations require explicit human approval"

rule review_external_comms priority 80:
  review when side_effect == "communication" or tool matches "^(email|mail|slack|sms)\\.send"
    reason "External messages require review before dispatch"
''',
    "mcp_safe": '''
policy "mcp_safe" version "1.0.0" default allow
  description "Recommended firewall policy for wrapping arbitrary third-party MCP servers."
  scan_injection true
  redact_secrets true
  injection_threshold 0.42
  budget max_calls_per_minute 90 max_tool_calls_per_session 300 max_repeated_identical_calls 4

rule deny_tainted_exec_or_delete priority 110:
  deny when is_tainted == true and (tool matches "exec|shell|delete|drop|write|push|send|post")
    reason "External MCP data cannot trigger mutating, network, or exec tools"

rule deny_sensitive_paths priority 105:
  deny when args.path matches "\\.ssh|\\.aws|\\.env|id_rsa|/etc/passwd|/etc/shadow"
    reason "Access to credentials or host secret files is blocked"

rule deny_metadata_ssrf priority 105:
  deny when args.url matches "169\\.254\\.169\\.254|metadata\\.google\\.internal"
    reason "Cloud instance metadata access is forbidden"

rule review_write_tools priority 75:
  review when tool matches "\\.(write|delete|create|update|push|send)$"
    reason "Mutating MCP tool call requires human confirmation"
''',
    "finance_ops": '''
policy "finance_ops" version "1.0.0" default allow
  description "Governance policy for invoice reconciliation, ERP writes, and refund agents."
  scan_injection true
  redact_secrets true
  injection_threshold 0.45
  budget max_calls_per_minute 40 max_mutations_per_session 15 max_cost_usd_per_session 50.0 max_repeated_identical_calls 3

rule deny_tainted_payout priority 120:
  deny when is_tainted == true and tool matches "refund|payout|wire|transfer|invoice\\.pay"
    reason "External/untrusted text cannot initiate payouts or transfers"

rule deny_excessive_refund priority 110:
  deny when tool matches "refund|payout" and args.amount > 10000
    reason "Single refund/payout above $10,000 exceeds automated policy ceiling"

rule review_medium_refund priority 90:
  review when tool matches "refund|payout" and args.amount > 500
    reason "Refunds/payouts over $500 require finance-team approval"

rule review_erp_write priority 80:
  review when tool matches "^erp\\.(write|post|update|close)"
    reason "ERP ledger mutations require controller review"
''',
    "code_exec_sandbox": '''
policy "code_exec_sandbox" version "1.0.0" default review
  description "Default-review sandbox policy for coding and repository automation agents."
  scan_injection true
  redact_secrets true
  budget max_calls_per_minute 60 max_mutations_per_session 40 max_repeated_identical_calls 3

rule allow_reads priority 90:
  allow when tool matches "^(fs|git|repo)\\.(read|list|search|status|diff|log)$"
    reason "Read-only repository inspection is permitted"

rule deny_destructive_shell priority 120:
  deny when args.command matches "rm\\s+-[a-z]*r[a-z]*f\\s+/|curl[^|]+\\|\\s*(sh|bash)|mkfs\\.|dd\\s+if="
    reason "Destructive or piped remote-execution shell command denied"

rule deny_force_push priority 115:
  deny when tool == "git.push" and (args.force == true or args.branch == "main" or args.branch == "master")
    reason "Direct force-push or push to main/master is blocked"

rule deny_secret_files priority 110:
  deny when args.path matches "\\.env|\\.pem$|\\.key$|id_rsa|\\.aws/credentials"
    reason "Secret files may not be read or modified by coding agents"
''',
}


def list_builtin_policies() -> list[str]:
    return sorted(_BUILTIN_SOURCES.keys())


def get_builtin_policy(name: str) -> Policy:
    if name not in _BUILTIN_SOURCES:
        available = ", ".join(list_builtin_policies())
        raise KeyError(f"Unknown built-in policy {name!r}; available: {available}")
    return parse_policy_dsl(_BUILTIN_SOURCES[name])
