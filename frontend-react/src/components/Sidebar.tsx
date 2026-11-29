
import {
  Activity,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  MessageSquare,
  Plus,
  ShieldCheck,
  LayoutDashboard,
} from "lucide-react";

import type { ChatMessage, Page } from "../types";

interface SidebarProps {
  page: Page;
  setPage: (page: Page) => void;
  messages: ChatMessage[];
  newChat: () => void;
  backendOnline: boolean;
  collapsed: boolean;
  setCollapsed: (value: boolean) => void;
}

const navigation = [
  {
    id: "dashboard" as Page,
    label: "Overview",
    icon: LayoutDashboard,
  },
  {
    id: "assistant" as Page,
    label: "AI Workspace",
    icon: MessageSquare,
  },
  {
    id: "knowledge" as Page,
    label: "Knowledge Base",
    icon: BookOpen,
  },
  {
    id: "audit" as Page,
    label: "Audit Workspace",
    icon: FileSearch,
  },
];

export default function Sidebar({
  page,
  setPage,
  messages,
  newChat,
  backendOnline,
  collapsed,
  setCollapsed,
}: SidebarProps) {
  const recentQuestions = messages
    .filter((message) => message.role === "user")
    .slice()
    .reverse()
    .slice(0, 5);

  return (
    <aside className={`sidebar ${collapsed ? "sidebar-collapsed" : ""}`}>
      <div className="sidebar-top">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={21} strokeWidth={2} />
          </div>

          {!collapsed && (
            <div className="brand-text">
              <span className="brand-name">AuditRAG</span>
              <span className="brand-subtitle">SECURITY INTELLIGENCE</span>
            </div>
          )}
        </div>

        <button
          className="icon-button sidebar-toggle"
          onClick={() => setCollapsed(!collapsed)}
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? (
            <ChevronRight size={17} />
          ) : (
            <ChevronLeft size={17} />
          )}
        </button>
      </div>

      <button
        className="new-chat-button"
        onClick={newChat}
        title="New conversation"
      >
        <Plus size={17} />

        {!collapsed && <span>New conversation</span>}
      </button>

      <div className="sidebar-section">
        {!collapsed && (
          <span className="sidebar-section-label">WORKSPACE</span>
        )}

        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.id}
                className={`nav-item ${page === item.id ? "active" : ""}`}
                onClick={() => setPage(item.id)}
                title={collapsed ? item.label : undefined}
              >
                <Icon size={18} strokeWidth={1.8} />

                {!collapsed && <span>{item.label}</span>}
              </button>
            );
          })}
        </nav>
      </div>

      {!collapsed && (
        <div className="sidebar-section history-section">
          <span className="sidebar-section-label">RECENT ACTIVITY</span>

          {recentQuestions.length === 0 ? (
            <div className="history-empty">
              Conversations will appear here.
            </div>
          ) : (
            recentQuestions.map((message) => (
              <button
                key={message.id}
                className="history-item"
                onClick={() => setPage("assistant")}
                title={message.content}
              >
                <MessageSquare size={15} />

                <span>{message.content}</span>
              </button>
            ))
          )}
        </div>
      )}

      <div className="sidebar-bottom">
        <div className="system-status">
          <span
            className={`status-dot ${
              backendOnline ? "online" : "offline"
            }`}
          />

          {!collapsed && (
            <div>
              <span className="status-title">
                {backendOnline
                  ? "System connected"
                  : "System offline"}
              </span>

              <span className="status-subtitle">
                {backendOnline
                  ? "API available"
                  : "Check backend"}
              </span>
            </div>
          )}
        </div>

        {!collapsed && (
          <div className="sidebar-footer">
            <Activity size={14} />
            <span>AI & Cybersecurity</span>
          </div>
        )}
      </div>
    </aside>
  );
}
