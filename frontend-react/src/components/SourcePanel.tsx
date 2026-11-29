import { useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  ChevronDown,
  ChevronUp,
  FileText,
  Hash,
} from "lucide-react";

import type { Source } from "../types";

interface SourcePanelProps {
  sources?: Source[];
}

export default function SourcePanel({
  sources = [],
}: SourcePanelProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [expandedSource, setExpandedSource] = useState<number | null>(
    null
  );

  if (!sources.length) {
    return null;
  }

  return (
    <section className="sources-container">
      <button
        type="button"
        className="sources-header"
        onClick={() => setIsOpen((previous) => !previous)}
        aria-expanded={isOpen}
      >
        <span className="sources-header-left">
          <FileText size={17} />
          <span>Sources consultées</span>
          <span className="source-count">{sources.length}</span>
        </span>

        {isOpen ? (
          <ChevronUp size={17} />
        ) : (
          <ChevronDown size={17} />
        )}
      </button>

      {isOpen && (
        <div className="source-list">
          {sources.map((source, index) => {
            const isExpanded = expandedSource === index;

            const sourceName =
              source.source || `Source ${index + 1}`;

            return (
              <article className="source-item" key={`${sourceName}-${index}`}>
                <button
                  type="button"
                  className="source-item-header"
                  onClick={() =>
                    setExpandedSource(isExpanded ? null : index)
                  }
                  aria-expanded={isExpanded}
                >
                  <span className="source-file-icon">
                    <FileText size={17} />
                  </span>

                  <span className="source-meta">
                    <span className="source-name">{sourceName}</span>

                    <span className="source-location">
                      <Hash size={12} />
                      Lignes {source.start_line ?? "?"}–{source.end_line ?? "?"}
                    </span>
                  </span>

                  {isExpanded ? (
                    <ChevronUp size={16} />
                  ) : (
                    <ChevronDown size={16} />
                  )}
                </button>

                {isExpanded && (
                  <div className="source-details">
                    <div className="source-details-grid">
                      <div>
                        <span className="detail-label">
                          Type de document
                        </span>
                        <span className="detail-value">
                          {source.source_type || "Non spécifié"}
                        </span>
                      </div>

                      {source.rank !== undefined && (
                        <div>
                          <span className="detail-label">
                            Rang de récupération
                          </span>
                          <span className="detail-value">
                            {source.rank}
                          </span>
                        </div>
                      )}

                      {source.distance !== undefined && (
                        <div>
                          <span className="detail-label">
                            Distance vectorielle
                          </span>
                          <span className="detail-value">
                            {source.distance}
                          </span>
                        </div>
                      )}
                    </div>

                    {source.commit && (
                      <div className="source-commit">
                        <span className="detail-label">Commit</span>
                        <code>{source.commit}</code>
                      </div>
                    )}

                    {source.excerpt?.trim() ? (
                      <div className="source-excerpt">
                        <span className="detail-label">
                          Extrait du document
                        </span>

                        <div className="source-excerpt-content markdown-content">
                          <ReactMarkdown remarkPlugins={[remarkGfm]}>
                            {source.excerpt}
                          </ReactMarkdown>
                        </div>
                      </div>
                    ) : (
                      <p className="source-empty">
                        Aucun extrait disponible pour cette source.
                      </p>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}