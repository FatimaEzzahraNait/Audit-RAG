
export type Page =
  | "dashboard"
  | "assistant"
  | "knowledge"
  | "audit";

export type MessageRole = "user" | "assistant";

export type Intent =
  | "general"
  | "document"
  | "audit"
  | "followup"
  | "unknown"
  | "error"
  | "out_of_scope";

export interface Source {
  source?: string;
  source_type?: string;
  source_path?: string;
  start_line?: number | string;
  end_line?: number | string;
  page?: number | string;
  rank?: number;
  distance?: number;
  commit?: string;
  excerpt?: string;
  repository_state?: string;
  sha256?: string;
  standard?: string;
  version?: string;
}

export interface EvidenceStatus {
  configuration?: string;
  execution?: string;
  results?: string;
  remediation?: string;
  official_reference?: string;
}

export interface ChatMessage {
  id: string;
  role: MessageRole;
  content: string;
  createdAt: string;
  intent?: Intent;
  sources?: Source[];
  audit_status?: string | null;
  evidence_status?: EvidenceStatus | null;
  gaps?: string[];
  recommendations?: string[];
}

export interface AuditResult {
  question?: string;
  answer?: string;
  intent?: Intent;
  control?: Record<string, unknown> | string | null;
  audit_status?: string | null;
  evidence_status?: EvidenceStatus | null;
  evidence_details?: EvidenceStatus | null;
  sources?: Source[];
  gaps?: string[];
  recommendations?: string[];
  retrieved_count?: number;
  model?: string;
  processing_time?: number;
  timings?: Record<string, number>;
}

export interface BackendStatus {
  ready?: boolean;
  indexed_chunks?: number;
  model?: string;
  repository?: string;
  [key: string]: unknown;
}
