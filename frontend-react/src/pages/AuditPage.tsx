
import {
  FileSearch,
  ShieldCheck,
  AlertTriangle,
  ClipboardCheck,
  Lightbulb,
} from "lucide-react";

import type { AuditResult, Page } from "../types";
import SourcePanel from "../components/SourcePanel";
import StatusBadge from "../components/StatusBadge";

interface AuditPageProps {
  result: AuditResult | null;
  setPage: (page: Page) => void;
}

export default function AuditPage({
  result,
  setPage,
}: AuditPageProps) {
  if (!result) {
    return (
      <div className="page-content audit-page">
        <div className="page-heading">
          <div>
            <div className="eyebrow">SECURITY ASSESSMENT</div>
            <h1>Audit Workspace</h1>
            <p>
              Review technical observations and evidence.
            </p>
          </div>
        </div>

        <div className="audit-empty">
          <div className="audit-empty-icon">
            <FileSearch size={24} />
          </div>

          <h2>No audit analysis available</h2>

          <p>
            Perform an audit-related analysis in the AI Workspace
            to display its findings here.
          </p>

          <button
            className="primary-button"
            onClick={() => setPage("assistant")}
          >
            Open AI Workspace
          </button>
        </div>
      </div>
    );
  }

  const gaps = result.gaps || [];
  const recommendations = result.recommendations || [];
  const sources = result.sources || [];

  return (
    <div className="page-content audit-page">
      <div className="page-heading">
        <div>
          <div className="eyebrow">SECURITY ASSESSMENT</div>
          <h1>Audit Workspace</h1>
          <p>
            Evidence-based review of the latest security analysis.
          </p>
        </div>

        <StatusBadge
          label="Human validation required"
          type="warning"
        />
      </div>

      <div className="audit-question-card">
        <div className="audit-question-label">
          <FileSearch size={15} />
          AUDIT QUESTION
        </div>

        <h2>{result.question || "Audit analysis"}</h2>

        {result.control && (
          <div className="control-tag">
            Control: {result.control}
          </div>
        )}
      </div>

      <div className="audit-metrics">
        <div className="audit-metric">
          <ShieldCheck size={18} />
          <span>Audit status</span>
          <strong>{result.audit_status || "Not specified"}</strong>
        </div>

        <div className="audit-metric">
          <ClipboardCheck size={18} />
          <span>Evidence status</span>
          <strong>{result.evidence_status || "Not specified"}</strong>
        </div>

        <div className="audit-metric">
          <AlertTriangle size={18} />
          <span>Identified gaps</span>
          <strong>{gaps.length}</strong>
        </div>

        <div className="audit-metric">
          <Lightbulb size={18} />
          <span>Recommendations</span>
          <strong>{recommendations.length}</strong>
        </div>
      </div>

      <section className="audit-section">
        <div className="audit-section-heading">
          <FileSearch size={18} />
          <h2>Technical observations</h2>
        </div>

        <div className="audit-answer">
          {result.answer}
        </div>
      </section>

      <section className="audit-section">
        <div className="audit-section-heading">
          <AlertTriangle size={18} />
          <h2>Identified gaps</h2>
        </div>

        {gaps.length === 0 ? (
          <p className="section-empty">
            No gaps were returned for this analysis.
          </p>
        ) : (
          <ul className="finding-list">
            {gaps.map((gap, index) => (
              <li key={index}>{gap}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="audit-section">
        <div className="audit-section-heading">
          <Lightbulb size={18} />
          <h2>Recommendations</h2>
        </div>

        {recommendations.length === 0 ? (
          <p className="section-empty">
            No recommendations were returned.
          </p>
        ) : (
          <ul className="recommendation-list">
            {recommendations.map((recommendation, index) => (
              <li key={index}>{recommendation}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="audit-section">
        <div className="audit-section-heading">
          <ClipboardCheck size={18} />
          <h2>Evidence and sources</h2>
        </div>

        <SourcePanel sources={sources} />
      </section>

      <div className="audit-disclaimer">
        <ShieldCheck size={18} />
        <p>
          This analysis is intended to support the auditor.
          It is not an automatic certification of compliance.
          Findings must be validated against the original source
          documents and technical evidence.
        </p>
      </div>
    </div>
  );
}

