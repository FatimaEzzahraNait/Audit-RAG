
import {
  BookOpen,
  FileText,
  FolderGit2,
  Database,
  Search,
  ExternalLink,
} from "lucide-react";

import type { BackendStatus } from "../types";

interface KnowledgeBaseProps {
  status: BackendStatus | null;
}

const documents = [
  {
    name: "NIST SP 800-218",
    type: "Security standard",
    description: "Secure Software Development Framework",
    tag: "Official reference",
  },
  {
    name: "SSDF Control Mapping",
    type: "Control mapping",
    description: "Local mapping of SSDF security practices",
    tag: "Structured knowledge",
  },
  {
    name: "OWASP Juice Shop workflows",
    type: "Repository evidence",
    description: "CI/CD workflows and security automation configurations",
    tag: "Technical evidence",
  },
  {
    name: "DevSecOps Audit Guide",
    type: "Methodology",
    description: "Local audit guide and assessment methodology",
    tag: "Methodology",
  },
];

export default function KnowledgeBase({
  status,
}: KnowledgeBaseProps) {
  return (
    <div className="page-content knowledge-page">
      <div className="page-heading">
        <div>
          <div className="eyebrow">RETRIEVAL & KNOWLEDGE</div>
          <h1>Knowledge Base</h1>
          <p>
            Explore the sources used by AuditRAG to generate
            grounded answers and support security assessments.
          </p>
        </div>
      </div>

      <div className="knowledge-summary">
        <div className="knowledge-summary-icon">
          <Database size={20} />
        </div>

        <div>
          <span className="summary-label">Vector index</span>
          <h2>{status?.indexed_chunks ?? "Unavailable"} passages</h2>
          <p>
            {status?.ready
              ? "The retrieval index is available."
              : "The index is not currently ready."}
          </p>
        </div>
      </div>

      <div className="knowledge-toolbar">
        <div className="knowledge-search">
          <Search size={16} />
          <input
            placeholder="Search documents..."
            disabled
          />
        </div>

        <span className="toolbar-note">
          Document management coming in a future version
        </span>
      </div>

      <div className="document-list">
        {documents.map((document, index) => (
          <div className="document-row" key={document.name}>
            <div className="document-icon">
              {index === 0 ? (
                <BookOpen size={18} />
              ) : index === 2 ? (
                <FolderGit2 size={18} />
              ) : (
                <FileText size={18} />
              )}
            </div>

            <div className="document-main">
              <h3>{document.name}</h3>
              <p>{document.description}</p>
            </div>

            <div className="document-type">
              {document.type}
            </div>

            <span className="document-tag">
              {document.tag}
            </span>
          </div>
        ))}
      </div>

      <div className="knowledge-note">
        <BookOpen size={17} />

        <div>
          <strong>Source integrity</strong>
          <p>
            A document's presence in the index does not
            automatically make it trustworthy or constitute
            compliance evidence. Its origin, content and relevance
            must be assessed.
          </p>
        </div>
      </div>
    </div>
  );
}
