/** Shared type contracts from SPEC.md. Types only: no runtime code before Phase 2. */

export type Mode = "enforce" | "observe";

export type RuleAction = "allow" | "deny" | "require_approval";

export type AuditAction =
  | "allow"
  | "deny"
  | "approved"
  | "rejected"
  | "timeout"
  | "would_deny"
  | "would_require_approval";

/** One line of the audit log. Must never hold raw arguments, responses or matched values. */
export interface AuditRecord {
  timestamp: string;
  mode: Mode;
  tool: string;
  action: AuditAction;
  rule_id: string;
  redactions_count: number;
  latency_ms: number;
  args_sha256: string;
}
