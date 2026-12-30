export type SectionId = "overview" | "inbounds" | "users" | "routing" | "servers" | "system";
export type SystemTab = "security" | "telegram" | "subscriptions" | "logs" | "diagnostics" | "panel";

export interface AuthState {
  authenticated: boolean;
  setup_required: boolean;
  totp_enabled: boolean;
  csrf_token?: string;
  secret_path?: string;
}

export interface SelectOption {
  value: string;
  label: string;
}

export interface FieldSpec {
  key: string;
  label: string;
  kind: "text" | "number" | "select" | "bool" | "secret" | "domain" | "file";
  default: unknown;
  required: boolean;
  options: SelectOption[];
  generator: string | null;
  advanced: boolean;
  help: string;
}

export interface ProtocolSchema {
  id: string;
  label: string;
  cardinality: "multi" | "singleton";
  transport: "tcp" | "udp" | "mixed";
  default_port: number;
  needs_domain: boolean;
  supports_hot_sync: boolean;
  uses_caddy: boolean;
  fields: FieldSpec[];
}

export interface DecoyTheme {
  name: string;
  label: string;
  description: string;
}

export interface SchemasResponse {
  protocols: ProtocolSchema[];
  decoy_themes: DecoyTheme[];
  awg_strategies: SelectOption[];
  awg_carriers: SelectOption[];
}

export interface NodeRecord {
  id: string;
  name: string;
  role: string;
  host: string;
  status: string;
  connected?: boolean;
  in_subscription: boolean;
  agent_cert_fp: string;
  cpu_pct: number;
  ram_pct: number;
  disk_pct: number;
  uptime_sec: number;
  ping_ms: number | null;
  meta: Record<string, unknown>;
  last_seen_at: number | null;
}

export interface SessionRecord {
  id: number;
  inbound: string;
  inbound_type?: string;
  last_inbound?: string;
  user: string;
  source: string;
  destination: string;
  network?: string;
  outbound?: string;
  started_at?: string;
  up_bytes?: number;
  down_bytes?: number;
}

export interface RuleSetPreset {
  tag: string;
  label: string;
  kind: string;
  url: string;
}

export interface CascadeOutbound {
  id: string;
  label: string;
  exit_node_id: string;
}

export interface WarpProbeItem {
  address: string;
  port: number;
  endpoint?: string;
  handshake_ms?: number;
  rtt_ms?: number;
  loss_percent?: number;
}

export interface InboundRecord {
  id: string;
  node_id: string;
  tag: string;
  name: string;
  protocol: string;
  enabled: boolean;
  listen_port: number;
  internal_port: number | null;
  domain: string;
  settings: Record<string, unknown>;
  sort_order: number;
  created_at: number;
}

export interface UserDevice {
  hwid_hash: string;
  model: string;
  os: string;
  app: string;
  ip: string;
  first_seen_at: number;
  last_seen_at: number;
}

export interface IndividualExport {
  kind: string;
  tag: string;
  name: string;
  formats: Record<string, unknown>;
}

export interface UserRecord {
  id: string;
  name: string;
  uuid: string;
  status: string;
  quota_bytes: number;
  used_bytes: number;
  expires_at: number | null;
  hwid_limit: number;
  created_at: number;
  sub_url: string;
  device_count: number;
  disallowed_inbound_ids: string[];
  devices?: UserDevice[];
  individual_configs?: IndividualExport[];
}

export interface RoutingOutbound {
  id: string;
  name: string;
  type: string;
  enabled: boolean;
  settings: Record<string, unknown>;
}

export interface RoutingRule {
  id: string;
  priority: number;
  label: string;
  match_type: string;
  match_value: string;
  outbound_id: string;
  enabled: boolean;
}

export interface RoutingResponse {
  outbounds: RoutingOutbound[];
  rules: RoutingRule[];
  dns: Record<string, unknown>;
  dns_presets: string[];
  builtin_rule_sets?: RuleSetPreset[];
  cascade_outbounds?: CascadeOutbound[];
}

export interface OverviewResponse {
  core_status: string;
  core_version: string;
  active_sessions: number;
  users_total: number;
  users_active: number;
  inbounds_total: number;
  inbounds_enabled: number;
  nodes_total: number;
  nodes_online: number;
  bans_active: number;
  traffic_24h: { rx_bytes: number; tx_bytes: number };
  pending_changes: number;
  nodes: NodeRecord[];
  active_inbounds: InboundRecord[];
  dns: Record<string, unknown>;
  telegram_enabled: boolean;
}

export interface TrafficPoint {
  ts_bucket: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface TrafficResponse {
  range: string;
  granularity: string;
  since_ts: number;
  points: TrafficPoint[];
}

export interface CascadeRecord {
  id?: string;
  entry_node_id: string;
  exit_node_id: string;
  label: string;
  enabled: boolean;
  transit_port?: number;
}

export interface SecurityBan {
  ip_cidr: string;
  source: string;
  reason: string;
  created_at: number;
  expires_at: number | null;
}

export interface DiagnosticCheck {
  name: string;
  status: "ok" | "warn" | "fail" | "skip";
  summary: string;
  details: Record<string, unknown>;
}

export interface DiagnosticsResponse {
  timestamp: number;
  status: "ok" | "warn" | "fail";
  checks: DiagnosticCheck[];
}

export interface PendingResponse {
  count: number;
  items: Array<{ reason: string; ts: number }>;
}
