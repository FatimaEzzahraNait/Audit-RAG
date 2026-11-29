
import { ChevronRight } from "lucide-react";
import type { Page } from "../types";

interface HeaderProps {
  page: Page;
}

const titles: Record<Page, string> = {
  dashboard: "Overview",
  assistant: "AI Workspace",
  knowledge: "Knowledge Base",
  audit: "Audit Workspace",
};

const descriptions: Record<Page, string> = {
  dashboard: "Platform status and audit intelligence",
  assistant: "Ask questions and investigate security evidence",
  knowledge: "Manage and explore the knowledge corpus",
  audit: "Review evidence, findings and recommendations",
};

export default function Header({ page }: HeaderProps) {
  return (
    <header className="top-header">
      <div className="breadcrumb">
        <span className="breadcrumb-root">AuditRAG</span>
        <ChevronRight size={14} />
        <span className="breadcrumb-current">{titles[page]}</span>
      </div>

      <div className="header-right">
        <div className="header-project">
          <span className="project-indicator" />
          <span>OWASP Juice Shop</span>
        </div>
      </div>
    </header>
  );
}
