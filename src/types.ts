export type PageId =
  | "dashboard"
  | "cases"
  | "new-analysis"
  | "history"
  | "integrity"
  | "indicators"
  | "rules"
  | "reports"
  | "audit"
  | "settings"
  | "about"
  | "safe-test-data";

export interface NavigationItem {
  id: PageId;
  label: string;
  iconName: string;
  category: "operations" | "intel" | "system";
}

export interface CaseItem {
  id: string; // format: TL-YYYY-0001
  title: string;
  description: string;
  status: "New" | "Under Investigation" | "Suspicious" | "Malicious" | "Benign" | "False Positive" | "Closed";
  priority: "Low" | "Medium" | "High" | "Critical";
  analystName: string;
  createdAt: string;
  updatedAt: string;
  conclusion: string;
  relatedSamplesCount: number;
}

export interface IndicatorItem {
  id: string;
  type: "ip" | "domain" | "hash" | "url" | "registry";
  value: string;
  threatScore: number;
  source: string;
  status: "verified" | "suspicious" | "clean";
  observedAt: string;
}

export interface RuleItem {
  id: string;
  name: string;
  type: "YARA" | "Sigma" | "Snort";
  severity: "low" | "medium" | "high";
  author: string;
  description: string;
  code: string;
}

export interface AuditLogItem {
  id: string;
  timestamp: string;
  user: string;
  action: string;
  module: string;
  ip: string;
  entityType: string;
  entityId: string;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  description: string;
}

export interface HistoryItem {
  id: string;
  fileName: string;
  fileSize: string;
  fileType: string;
  sha256: string;
  status: "Malicious" | "Suspicious" | "Clean" | "Undetermined";
  timestamp: string;
}

export interface DefensiveRule {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  patternType: "string" | "regex";
  pattern: string;
  caseSensitive: boolean;
  scoreImpact: number;
  enabled: boolean;
  explanation: string;
  isCustom?: boolean;
}

export type DemoRole = "Administrator" | "Analyst" | "Viewer";

export interface DemoUser {
  id: string;
  username: string;
  fullName: string;
  email: string;
  role: DemoRole;
  createdAt: string;
}

