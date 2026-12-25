export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type ScanMode = "public" | "local_lab";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface User {
  id: number;
  username: string;
  email: string;
  default_scan_mode: ScanMode;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface SeveritySummary {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Informational: number;
}

export interface ModuleStatus {
  module: string;
  label: string;
  status: string;
  findings_count: number;
  duration_ms: number | null;
  message: string | null;
  error: string | null;
}

export interface Scan {
  id: number;
  target_url: string;
  status: ScanStatus;
  authorization_confirmed: boolean;
  authorization_timestamp: string | null;
  scan_mode: ScanMode;
  enabled_modules: string[];
  progress: number;
  current_module: string | null;
  module_statuses: Record<string, ModuleStatus>;
  started_at: string | null;
  completed_at: string | null;
  total_findings: number;
  severity_summary: SeveritySummary;
  error_message: string | null;
  created_at: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface FindingReference {
  title: string;
  url: string;
}

export interface Finding {
  id: number;
  scan_id: number;
  vulnerability_name: string;
  category: string;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  description: string;
  technical_explanation: string;
  why_it_matters: string;
  potential_impact: string;
  affected_url: string;
  evidence: string;
  remediation: string;
  confidence: string;
  scanner_module: string;
  references: FindingReference[];
  created_at: string;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface ScanActivityPoint {
  date: string;
  scans: number;
  findings: number;
}

export interface DashboardStats {
  total_scans: number;
  completed_scans: number;
  active_scans: number;
  total_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  informational_findings: number;
  severity_distribution: Record<string, number>;
  findings_by_category: CategoryCount[];
  scan_activity: ScanActivityPoint[];
  recent_findings: Finding[];
}

export interface SystemStatus {
  app_name: string;
  environment: string;
  local_lab_mode_enabled: boolean;
  local_lab_allowed_hosts: string[];
  zap_enabled: boolean;
  zap_runner: string;
  zap_available: boolean;
  zap_status_message: string;
  max_concurrent_per_user: number;
  max_urls_per_scan: number;
  scan_request_interval_seconds: number;
}

export const ALL_MODULES = [
  {
    key: "http_headers",
    label: "HTTP Security Headers",
    description: "CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy",
  },
  {
    key: "tls",
    label: "TLS/SSL Analysis",
    description: "Certificate validity, expiry, hostname match, issuer, key strength, legacy protocols",
  },
  {
    key: "cookies",
    label: "Cookie Security",
    description: "HttpOnly, Secure, SameSite, and session lifetime checks (values always redacted)",
  },
  {
    key: "cors",
    label: "CORS Configuration",
    description: "Safe Origin reflection, wildcard, null origin, and credential combination checks",
  },
  {
    key: "http_methods",
    label: "HTTP Method Analysis",
    description: "Non-destructive OPTIONS enumeration and safe TRACE reflection check",
  },
  {
    key: "exposure",
    label: "Information Disclosure",
    description: "Version banners, directory listings, and bounded well-known exposure probes",
  },
  {
    key: "zap_baseline",
    label: "OWASP ZAP Baseline",
    description: "Optional passive-only ZAP scan (reports unavailable status cleanly if disabled)",
  },
] as const;
