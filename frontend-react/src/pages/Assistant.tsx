
import { useState, useRef, useEffect } from "react";
import type {
  Dispatch,
  SetStateAction,
  FormEvent,
  KeyboardEvent,
} from "react";

import {
  ArrowUp,
  ShieldCheck,
  FileSearch,
  BookOpen,
  Code2,
} from "lucide-react";

import type { ChatMessage, AuditResult, Source, Intent } from "../types";
import ChatMessageComponent from "../components/ChatMessage";
import { askAuditRAG } from "../api";

interface AssistantProps {
  messages: ChatMessage[];
  setMessages: Dispatch<SetStateAction<ChatMessage[]>>;
  setLatestAudit: (result: AuditResult | null) => void;
}

const suggestions = [
  {
    icon: ShieldCheck,
    title: "Analyze security controls",
    description: "Explore NIST SSDF requirements and controls.",
    question:
      "Explique-moi les principaux contrôles du NIST SSDF applicables à un projet DevSecOps.",
  },
  {
    icon: FileSearch,
    title: "Investigate repository evidence",
    description: "Find security evidence in the repository.",
    question:
      "Analyse les preuves de sécurité disponibles dans le repository Juice Shop.",
  },
  {
    icon: Code2,
    title: "Review CI/CD workflows",
    description: "Understand security checks in GitHub Actions.",
    question:
      "Explique-moi les contrôles de sécurité présents dans le fichier ci.yml.",
  },
  {
    icon: BookOpen,
    title: "Explore PW.7.2",
    description: "Understand the requirement and its evidence.",
    question:
      "Analyse le contrôle NIST SSDF PW.7.2 et identifie les preuves disponibles dans le repository.",
  },
];

function safeString(value: unknown, fallback = ""): string {
  if (typeof value === "string") return value;

  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }

  return fallback;
}

function safeIntent(value: unknown): Intent {
  const allowed: Intent[] = [
    "general",
    "document",
    "audit",
    "followup",
    "unknown",
    "error",
  ];

  return typeof value === "string" &&
    allowed.includes(value as Intent)
    ? (value as Intent)
    : "unknown";
}

function safeSources(value: unknown): Source[] {
  if (!Array.isArray(value)) return [];

  return value.map((item): Source => {
    const source =
      item && typeof item === "object"
        ? (item as Record<string, unknown>)
        : {};

    return {
      source: safeString(source.source, "Unknown source"),
      source_type: safeString(source.source_type),

      start_line:
        typeof source.start_line === "number" ||
        typeof source.start_line === "string"
          ? source.start_line
          : undefined,

      end_line:
        typeof source.end_line === "number" ||
        typeof source.end_line === "string"
          ? source.end_line
          : undefined,

      commit: safeString(source.commit),
      excerpt: safeString(source.excerpt),

      rank:
        typeof source.rank === "number"
          ? source.rank
          : undefined,

      distance:
        typeof source.distance === "number"
          ? source.distance
          : undefined,
    };
  });
}

function safeStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];

  return value.map((item) =>
    safeString(item, "Unspecified item")
  );
}

export default function Assistant({
  messages,
  setMessages,
  setLatestAudit,
}: AssistantProps) {
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const hasMessages = messages.length > 0;

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({
      behavior: "smooth",
      block: "end",
    });
  }, [messages, loading]);

  useEffect(() => {
    const textarea = textareaRef.current;

    if (!textarea) return;

    textarea.style.height = "auto";
    textarea.style.height = `${Math.min(
      textarea.scrollHeight,
      180
    )}px`;
  }, [question]);

  async function sendQuestion(customQuestion?: string) {
    const currentQuestion = (
      customQuestion ?? question
    ).trim();

    if (!currentQuestion || loading) return;

    setQuestion("");

    const userMessage: ChatMessage = {
      id: crypto.randomUUID(),
      role: "user",
      content: currentQuestion,
      createdAt: new Date().toISOString(),
    };

    const previousMessages = messages;

    setMessages((prev) => [...prev, userMessage]);
    setLoading(true);

    try {
      const result = await askAuditRAG(
        currentQuestion,
        previousMessages
      );

      const answer = safeString(
        result?.answer,
        "No answer generated."
      );

      const assistantMessage: ChatMessage = {
        id: crypto.randomUUID(),
        role: "assistant",
        content: answer,
        createdAt: new Date().toISOString(),
        intent: safeIntent(result?.intent),
        sources: safeSources(result?.sources),
        audit_status:
          typeof result?.audit_status === "string"
            ? result.audit_status
            : null,
        evidence_status:
          typeof result?.evidence_status === "string"
            ? result.evidence_status
            : null,
        gaps: safeStringArray(result?.gaps),
        recommendations: safeStringArray(
          result?.recommendations
        ),
      };

      setMessages((prev) => [...prev, assistantMessage]);

      if (
        result?.intent === "audit" ||
        result?.intent === "followup"
      ) {
        setLatestAudit(result);
      }
    } catch (error) {
      const errorMessage: ChatMessage = {
        id: crypto.randomUUID(),
        role: "assistant",
        content:
          "The request could not be processed. Please verify that the backend and Ollama are running.\n\n" +
          `Technical detail: ${
            error instanceof Error
              ? error.message
              : "Unknown error"
          }`,
        createdAt: new Date().toISOString(),
        intent: "error",
      };

      setMessages((prev) => [...prev, errorMessage]);
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    sendQuestion();
  }

  function handleKeyDown(
    event: KeyboardEvent<HTMLTextAreaElement>
  ) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();

      if (question.trim() && !loading) {
        sendQuestion();
      }
    }
  }

  return (
    <main
      className={`assistant-page ${
        hasMessages ? "has-messages" : "is-empty"
      }`}
    >
      {/* CONVERSATION */}
      {hasMessages ? (
        <div className="conversation">
          {messages.map((message) => (
            <ChatMessageComponent
              key={message.id}
              message={message}
            />
          ))}

          {loading && (
            <div className="loading-message">
              <div className="message-avatar assistant-avatar">
                <ShieldCheck size={18} />
              </div>

              <div className="loading-content">
                <span className="loading-label">
                  AuditRAG is thinking
                </span>

                <div className="loading-indicator">
                  <span />
                  <span />
                  <span />
                </div>
              </div>
            </div>
          )}

          <div ref={messagesEndRef} />
        </div>
      ) : (
        /* EMPTY STATE */
        <div className="assistant-empty">
          <div className="assistant-welcome">
            <div className="assistant-welcome-icon">
              <ShieldCheck size={25} />
            </div>

            <h1>How can I help you?</h1>

            <p>
              Ask questions about DevSecOps, security controls
              and audit evidence.
            </p>
          </div>

          <div className="assistant-suggestions">
            {suggestions.map((suggestion) => {
              const Icon = suggestion.icon;

              return (
                <button
                  key={suggestion.title}
                  type="button"
                  className="assistant-suggestion"
                  onClick={() =>
                    sendQuestion(suggestion.question)
                  }
                  disabled={loading}
                >
                  <div className="assistant-suggestion-icon">
                    <Icon size={18} />
                  </div>

                  <div className="assistant-suggestion-text">
                    <h3>{suggestion.title}</h3>
                    <p>{suggestion.description}</p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* MESSAGE COMPOSER */}
      <div className="assistant-composer-wrapper">
        <form
          className="assistant-composer"
          onSubmit={handleSubmit}
        >
          <textarea
            ref={textareaRef}
            value={question}
            onChange={(event) =>
              setQuestion(event.target.value)
            }
            onKeyDown={handleKeyDown}
            placeholder="Message AuditRAG..."
            rows={1}
            disabled={loading}
          />

          <button
            type="submit"
            className="assistant-send-button"
            disabled={!question.trim() || loading}
            aria-label="Send message"
            title="Send message"
          >
            <ArrowUp size={19} />
          </button>
        </form>

        <p className="assistant-disclaimer">
          AuditRAG can make mistakes. Verify important findings
          against the original evidence.
        </p>
      </div>
    </main>
  );
}
