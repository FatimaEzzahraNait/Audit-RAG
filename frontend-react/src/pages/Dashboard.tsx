
import {
  Activity,
  Database,
  ShieldCheck,
  Cpu,
  ArrowUpRight,
  FileSearch,
} from "lucide-react";

import type { BackendStatus, Page } from "../types";

interface DashboardProps {
  status: BackendStatus | null;
  backendOnline: boolean;
  setPage: (page: Page) => void;
}

export default function Dashboard({
  status,
  backendOnline,
  setPage,
}: DashboardProps) {
  const indexedChunks =
    typeof status?.indexed_chunks === "number"
      ? status.indexed_chunks
      : 0;

  const model =
    typeof status?.model === "string"
      ? status.model
      : "Unavailable";

  const knowledgeReady = status?.ready === true;

  return (
    <div className="page-content dashboard-page">

      {/* PAGE HEADER */}
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            SECURITY INTELLIGENCE PLATFORM
          </div>

          <h1>Overview</h1>

          <p>
            Monitor your AI audit assistant and explore the
            DevSecOps security knowledge base.
          </p>
        </div>
      </div>

      {/* SYSTEM METRICS */}
      <div className="metrics-grid">

        <div className="metric-card">
          <div className="metric-top">
            <span>API status</span>
            <Activity size={17} />
          </div>

          <div className="metric-value">
            {backendOnline ? "Online" : "Offline"}
          </div>

          <div className={`metric-foot ${
            backendOnline ? "metric-positive" : "metric-negative"
          }`}>
            {backendOnline
              ? "Backend responding"
              : "Connection unavailable"}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-top">
            <span>Indexed passages</span>
            <Database size={17} />
          </div>

          <div className="metric-value">
            {backendOnline ? indexedChunks : "—"}
          </div>

          <div className="metric-foot">
            Vector knowledge database
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-top">
            <span>Language model</span>
            <Cpu size={17} />
          </div>

          <div className="metric-value metric-model">
            {backendOnline ? model : "Unavailable"}
          </div>

          <div className="metric-foot">
            Local inference via Ollama
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-top">
            <span>Knowledge readiness</span>
            <ShieldCheck size={17} />
          </div>

          <div className="metric-value">
            {backendOnline
              ? knowledgeReady
                ? "Ready"
                : "Pending"
              : "Unknown"}
          </div>

          <div className="metric-foot">
            Retrieval system
          </div>
        </div>

      </div>

      {/* WORKSPACE */}
      <div className="dashboard-section">
        <div className="section-heading">
          <div>
            <h2>Workspace</h2>
            <p>Access your main investigation tools.</p>
          </div>
        </div>

        <div className="workspace-grid">

          <button
            className="workspace-card"
            onClick={() => setPage("assistant")}
          >
            <div className="workspace-icon blue">
              <Activity size={20} />
            </div>

            <div className="workspace-card-text">
              <h3>AI Workspace</h3>
              <p>
                Ask questions, investigate documents and
                analyze security evidence.
              </p>
            </div>

            <ArrowUpRight size={17} className="workspace-arrow" />
          </button>

          <button
            className="workspace-card"
            onClick={() => setPage("knowledge")}
          >
            <div className="workspace-icon slate">
              <Database size={20} />
            </div>

            <div className="workspace-card-text">
              <h3>Knowledge Base</h3>
              <p>
                Explore the standards, repository documents
                and indexed knowledge.
              </p>
            </div>

            <ArrowUpRight size={17} className="workspace-arrow" />
          </button>

          <button
            className="workspace-card"
            onClick={() => setPage("audit")}
          >
            <div className="workspace-icon green">
              <FileSearch size={20} />
            </div>

            <div className="workspace-card-text">
              <h3>Audit Workspace</h3>
              <p>
                Review findings, evidence status, gaps
                and recommendations.
              </p>
            </div>

            <ArrowUpRight size={17} className="workspace-arrow" />
          </button>

        </div>
      </div>

      {/* ACTIVE PROJECT */}
      <div className="dashboard-section">
        <div className="section-heading">
          <div>
            <h2>Active project</h2>
            <p>Current security analysis context.</p>
          </div>
        </div>

        <div className="project-panel">

          <div className="project-panel-main">
            <div className="project-symbol">
              <ShieldCheck size={22} />
            </div>

            <div>
              <h3>OWASP Juice Shop</h3>
              <p>DevSecOps repository security audit</p>
            </div>
          </div>

          <div className="project-info">
            <span className="project-info-label">
              Security framework
            </span>

            <span className="project-info-value">
              NIST SP 800-218 — SSDF
            </span>
          </div>

          <div className="project-info">
            <span className="project-info-label">
              AI engine
            </span>

            <span className="project-info-value">
              {model === "Unavailable"
                ? "Qwen local model"
                : model}
            </span>
          </div>

          <div className="project-info">
            <span className="project-info-label">
              Repository
            </span>

            <span className="project-info-value">
              {typeof status?.repository === "string"
                ? status.repository
                : "juice-shop-audit"}
            </span>
          </div>

        </div>
      </div>

      {/* DISCLAIMER */}
      <div className="notice">
        <ShieldCheck size={17} />

        <p>
          AuditRAG is an analytical support tool. Evidence,
          observations and compliance conclusions require human validation.
        </p>
      </div>

    </div>
  );
}
