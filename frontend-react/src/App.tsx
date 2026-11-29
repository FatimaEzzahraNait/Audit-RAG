
import { useEffect, useState } from "react";

import Sidebar from "./components/Sidebar";
import Header from "./components/Header";

import Dashboard from "./pages/Dashboard";
import Assistant from "./pages/Assistant";
import KnowledgeBase from "./pages/KnowledgeBase";
import AuditPage from "./pages/AuditPage";

import { getBackendStatus } from "./api";

import type {
  AuditResult,
  BackendStatus,
  ChatMessage,
  Page,
} from "./types";

// ============================================================
// STORAGE KEYS
// ============================================================

const MESSAGES_STORAGE_KEY = "audit-rag-messages-v1";
const AUDIT_STORAGE_KEY = "audit-rag-audit-v1";

// ============================================================
// RESTORE CONVERSATION
// ============================================================

function loadMessages(): ChatMessage[] {
  try {
    const saved = localStorage.getItem(MESSAGES_STORAGE_KEY);

    if (saved) {
      const parsed = JSON.parse(saved);

      return Array.isArray(parsed) ? parsed : [];
    }
  } catch (error) {
    console.error("Unable to restore messages:", error);
  }

  return [];
}

// ============================================================
// RESTORE LATEST AUDIT
// ============================================================

function loadAudit(): AuditResult | null {
  try {
    const saved = localStorage.getItem(AUDIT_STORAGE_KEY);

    if (saved) {
      return JSON.parse(saved);
    }
  } catch (error) {
    console.error("Unable to restore audit result:", error);
  }

  return null;
}

// ============================================================
// MAIN APPLICATION
// ============================================================

export default function App() {
  const [page, setPage] = useState<Page>("dashboard");

  const [messages, setMessages] = useState<ChatMessage[]>(
    loadMessages,
  );

  const [latestAudit, setLatestAudit] = useState<AuditResult | null>(
    loadAudit,
  );

  const [status, setStatus] = useState<BackendStatus | null>(null);

  const [backendOnline, setBackendOnline] = useState(false);

  const [statusLoading, setStatusLoading] = useState(true);

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  // ==========================================================
  // SAVE CONVERSATION
  // ==========================================================

  useEffect(() => {
    try {
      localStorage.setItem(
        MESSAGES_STORAGE_KEY,
        JSON.stringify(messages),
      );
    } catch (error) {
      console.error("Unable to save conversation:", error);
    }
  }, [messages]);

  // ==========================================================
  // SAVE LATEST AUDIT
  // ==========================================================

  useEffect(() => {
    try {
      if (latestAudit) {
        localStorage.setItem(
          AUDIT_STORAGE_KEY,
          JSON.stringify(latestAudit),
        );
      } else {
        localStorage.removeItem(AUDIT_STORAGE_KEY);
      }
    } catch (error) {
      console.error("Unable to save audit result:", error);
    }
  }, [latestAudit]);

  // ==========================================================
  // CHECK BACKEND STATUS
  // ==========================================================

  useEffect(() => {
    let isMounted = true;

    async function checkBackend() {
      try {
        const backendStatus = await getBackendStatus();

        if (!isMounted) return;

        // Validate the received response
        if (!backendStatus || typeof backendStatus !== "object") {
          throw new Error("Invalid backend status response.");
        }

        setStatus(backendStatus);
        setBackendOnline(true);

        console.log(
          "Backend status successfully received:",
          backendStatus,
        );

        console.log("DASHBOARD DEBUG:", {
          status: backendStatus,
          backendOnline: true,
          indexedChunks: backendStatus.indexed_chunks,
          model: backendStatus.model,
          ready: backendStatus.ready,
        });
      } catch (error) {
        if (!isMounted) return;

        setBackendOnline(false);

        console.error("Backend connection failed:", error);
      } finally {
        if (isMounted) {
          setStatusLoading(false);
        }
      }
    }

    // Initial check
    checkBackend();

    // Refresh status every 30 seconds
    const intervalId = window.setInterval(() => {
      checkBackend();
    }, 30000);

    return () => {
      isMounted = false;
      window.clearInterval(intervalId);
    };
  }, []);

  // ==========================================================
  // START NEW CONVERSATION
  // ==========================================================

  function newChat() {
    setMessages([]);
    setLatestAudit(null);
    setPage("assistant");

    localStorage.removeItem(MESSAGES_STORAGE_KEY);
    localStorage.removeItem(AUDIT_STORAGE_KEY);
  }

  // ==========================================================
  // PAGE ROUTING
  // ==========================================================

  function renderPage() {
    switch (page) {
      case "dashboard":
        return (
          <Dashboard
            status={status}
            backendOnline={backendOnline}
            setPage={setPage}
          />
        );

      case "assistant":
        return (
          <Assistant
            messages={messages}
            setMessages={setMessages}
            setLatestAudit={setLatestAudit}
          />
        );

      case "knowledge":
        return <KnowledgeBase status={status} />;

      case "audit":
        return (
          <AuditPage
            result={latestAudit}
            setPage={setPage}
          />
        );

      default:
        return null;
    }
  }

  // ==========================================================
  // APPLICATION LAYOUT
  // ==========================================================

  return (
    <div
      className="app-shell"
      data-backend-status={
        statusLoading
          ? "checking"
          : backendOnline
            ? "online"
            : "offline"
      }
    >
      <Sidebar
        page={page}
        setPage={setPage}
        messages={messages}
        newChat={newChat}
        backendOnline={backendOnline}
        collapsed={sidebarCollapsed}
        setCollapsed={setSidebarCollapsed}
      />

      <main
        className={`main-shell ${
          sidebarCollapsed ? "main-expanded" : ""
        }`}
      >
        <Header page={page} />

        <div className="main-content">
          {renderPage()}
        </div>
      </main>
    </div>
  );
}
