// Mirrors the API response models in src/sentinel/server/api/schemas.py.

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";
export type IncidentStatus = "new" | "triaged" | "investigating" | "contained" | "resolved" | "closed";
export type RunStatus = "pending_approval" | "queued" | "running" | "succeeded" | "failed" | "rejected";
export type Role = "admin" | "analyst" | "viewer";
export type DemoFilter = "all" | "real" | "demo";
export type Json = Record<string, unknown>;

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  user: User;
  permissions: string[];
}

export interface Technique {
  id: string;
  name: string;
  tactic: string;
}

export interface Endpoint {
  id: string;
  hostname: string;
  os_family: string;
  os_name: string;
  os_version: string;
  architecture: string;
  ip_addresses: string[];
  agent_version: string;
  enrolled_at: string;
  last_seen_at: string | null;
  boot_time: string | null;
  revoked: boolean;
  is_demo: boolean;
  status: "online" | "offline" | "pending" | "revoked";
  latest_metrics: {
    cpu_percent?: number;
    memory_percent?: number;
    memory_total_bytes?: number;
    uptime_seconds?: number;
    disks?: { mountpoint: string; fstype: string; total_bytes: number; used_bytes: number; percent: number }[];
    process_count?: number;
    collected_at?: string;
  } | null;
  fim_summary: { monitored_paths?: string[]; files_tracked?: number; baseline_created_at?: string | null } | null;
  collector_errors: string[];
  tags: string[];
  open_alerts: number;
}

export interface Metric {
  collected_at: string;
  cpu_percent: number;
  memory_percent: number;
  disk_max_percent: number;
  process_count: number;
}

export interface Process {
  pid: number;
  ppid: number | null;
  name: string;
  exe: string;
  cmdline: string;
  username: string;
  memory_percent: number;
  create_time: string | null;
}

export interface Service {
  name: string;
  display_name: string;
  status: string;
  start_type: string;
}

export interface Software {
  name: string;
  version: string;
  publisher: string;
}

export interface Connection {
  endpoint_id: string;
  protocol: string;
  local_address: string;
  local_port: number;
  remote_address: string;
  remote_port: number;
  status: string;
  pid: number | null;
  process_name: string;
  observed_at: string;
}

export interface Listening {
  id: number;
  endpoint_id: string;
  protocol: string;
  address: string;
  port: number;
  process_name: string;
  pid: number | null;
  first_seen_at: string;
  last_seen_at: string;
  is_active: boolean;
  in_baseline: boolean;
}

export interface ConnectionHistory {
  endpoint_id: string;
  protocol: string;
  remote_address: string;
  remote_port: number;
  process_name: string;
  first_seen_at: string;
  last_seen_at: string;
  times_seen: number;
}

export interface FimFile {
  endpoint_id: string;
  path: string;
  sha256: string | null;
  size_bytes: number | null;
  status: string;
  last_change: string;
  last_changed_at: string;
  change_count: number;
}

export interface FimEvent {
  id: number;
  endpoint_id: string;
  path: string;
  change_type: string;
  old_sha256: string | null;
  new_sha256: string | null;
  size_bytes: number | null;
  detected_at: string;
  is_demo: boolean;
}

export interface SecurityEvent {
  id: number;
  endpoint_id: string | null;
  category: string;
  event_type: string;
  severity: Severity;
  occurred_at: string;
  received_at: string;
  source: string;
  username: string;
  source_ip: string;
  message: string;
  data: Json;
  is_demo: boolean;
}

export interface Alert {
  id: number;
  rule_id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  endpoint_id: string | null;
  hostname: string | null;
  explanation: string;
  evidence: Json[];
  mitre: Technique[];
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  incident_id: number | null;
  resolved_at: string | null;
  is_demo: boolean;
}

export interface Suppression {
  id: number;
  rule_id: string;
  endpoint_id: string | null;
  match_key: string;
  match_value: string;
  reason: string;
  created_at: string;
  expires_at: string | null;
  hit_count: number;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  category: string;
  default_severity: Severity;
  mitre: Technique[];
  default_params: Json;
  false_positives: string;
  evaluated_on: "ingest" | "schedule";
  enabled: boolean;
  severity_override: Severity | null;
  parameters: Json;
  alerts_7d: number;
  suppressions: number;
  updated_at: string | null;
}

export interface IncidentSummary {
  id: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  assignee_id: number | null;
  assignee_name: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  closed_at: string | null;
  escalated: boolean;
  is_demo: boolean;
  alert_count: number;
}

export interface Note {
  id: number;
  author_name: string;
  body: string;
  created_at: string;
}

export interface Evidence {
  id: number;
  kind: string;
  title: string;
  content: string;
  data: Json;
  sha256: string;
  added_by_name: string;
  created_at: string;
}

export interface TimelineEntry {
  id: number;
  at: string;
  actor: string;
  kind: string;
  message: string;
}

export interface Incident extends IncidentSummary {
  description: string;
  resolution_summary: string;
  root_cause: string;
  alerts: Alert[];
  notes: Note[];
  evidence: Evidence[];
  timeline: TimelineEntry[];
}

export interface Run {
  id: number;
  workflow_key: string;
  trigger: string;
  status: RunStatus;
  dry_run: boolean;
  attempts: number;
  parameters: Json;
  result: Json;
  error: string;
  requested_by_name: string;
  approved_by_name: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Workflow {
  key: string;
  name: string;
  description: string;
  default_interval_seconds: number | null;
  default_params: Json;
  always_requires_approval: boolean;
  max_attempts: number;
  enabled: boolean;
  interval_seconds: number | null;
  parameters: Json;
  last_run: Run | null;
}

export interface ReportSummary {
  id: number;
  kind: string;
  title: string;
  period_start: string | null;
  period_end: string | null;
  incident_id: number | null;
  created_by: string;
  created_at: string;
  includes_demo_data: boolean;
}

export interface Report extends ReportSummary {
  content_markdown: string;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  ip_address: string;
  details: Json;
}

export interface EnrollmentToken {
  id: number;
  token_prefix: string;
  description: string;
  created_at: string;
  expires_at: string;
  used_at: string | null;
  endpoint_id: string | null;
  revoked: boolean;
  token?: string;
}

export interface RuntimeSetting {
  key: string;
  value: unknown;
  default: unknown;
  description: string;
  minimum: number | null;
  maximum: number | null;
  choices: string[] | null;
}

export interface SettingsResponse {
  runtime: RuntimeSetting[];
  environment: Json;
}

export interface Overview {
  generated_at: string;
  filter: DemoFilter;
  demo_data_present: boolean;
  endpoints: { total: number; online?: number; offline?: number; pending?: number; revoked?: number };
  active_alerts: Record<Severity, number>;
  alerts_by_rule_7d: { rule_id: string; count: number }[];
  mitre_7d: (Technique & { count: number })[];
  alerts_last_24h_hourly: number[];
  open_incidents: number;
  mttr_hours_30d: number | null;
  events_24h: number;
  fim_changes_24h: number;
  pending_approvals: number;
}

export interface AssistantStatus {
  provider: string;
  ai_enabled: boolean;
  model: string | null;
}

export interface AssistantAnswer {
  content: string;
  provider: string;
  model: string;
  redactions: Record<string, number>;
  injection_warnings: string[];
  data_sent: boolean;
  disclaimer: string;
}

export interface LiveMessage {
  type: string;
  data: Json;
  receivedAt: number;
}
