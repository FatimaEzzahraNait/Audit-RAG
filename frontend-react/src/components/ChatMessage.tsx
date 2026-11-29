import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  ShieldCheck,
  User,
  FileText,
  AlertTriangle,
  Lightbulb,
} from "lucide-react";

import type { ChatMessage } from "../types";
import SourcePanel from "./SourcePanel";

interface ChatMessageProps {
  message: ChatMessage;
}

function safeText(value: unknown, fallback = ""): string {
  if (typeof value === "string") return value;

  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }

  return fallback;
}

export default function ChatMessageComponent({
  message,
}: ChatMessageProps) {
  const isUser = message.role === "user";
  const isError = message.intent === "error";

  const content = safeText(
    message.content,
    "Aucun contenu disponible."
  );

  const sources = Array.isArray(message.sources)
    ? message.sources
    : [];

  const gaps = Array.isArray(message.gaps)
    ? message.gaps
    : [];

  const recommendations = Array.isArray(message.recommendations)
    ? message.recommendations
    : [];

  const auditStatus = safeText(message.audit_status);
  const evidenceStatus = safeText(message.evidence_status);
  const intent = safeText(message.intent);

  return (
    <article
      className={`chat-message ${
        isUser ? "user-message" : "assistant-message"
      } ${isError ? "error-message" : ""}`}
    >
      <div className="chat-message-header">
        <div
          className={`message-avatar ${
            isUser ? "user-avatar" : "assistant-avatar"
          }`}
        >
          {isUser ? <User size={18} /> : <ShieldCheck size={18} />}
        </div>

        <div className="message-author">
          <span className="message-author-name">
            {isUser ? "Vous" : "AuditRAG"}
          </span>

          {intent && !isUser && !isError && (
            <span className="message-intent">{intent}</span>
          )}
        </div>
      </div>

      <div className="chat-message-body">
        <div className="message-content markdown-content">
          <ReactMarkdown remarkPlugins={[remarkGfm]}>
            {content}
          </ReactMarkdown>
        </div>
      </div>

      {!isUser && !isError && (
        <div className="chat-message-extra">
          {(auditStatus || evidenceStatus) && (
            <div className="message-statuses">
              {auditStatus && (
                <div className="message-status-item">
                  <ShieldCheck size={15} />
                  <span>État de l'audit : {auditStatus}</span>
                </div>
              )}

              {evidenceStatus && (
                <div className="message-status-item">
                  <FileText size={15} />
                  <span>État des preuves : {evidenceStatus}</span>
                </div>
              )}
            </div>
          )}

          <SourcePanel sources={sources} />

          {gaps.length > 0 && (
            <section className="message-section gaps-section">
              <div className="message-section-title">
                <AlertTriangle size={16} />
                <span>Lacunes identifiées</span>
              </div>

              <ul className="message-list">
                {gaps.map((gap, index) => (
                  <li key={index}>
                    {safeText(gap, "Lacune non précisée")}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {recommendations.length > 0 && (
            <section className="message-section recommendations-section">
              <div className="message-section-title">
                <Lightbulb size={16} />
                <span>Recommandations</span>
              </div>

              <ul className="message-list">
                {recommendations.map((recommendation, index) => (
                  <li key={index}>
                    {safeText(
                      recommendation,
                      "Recommandation non précisée"
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </article>
  );
}