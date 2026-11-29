
import type {
  AuditResult,
  BackendStatus,
  ChatMessage,
} from "./types";

const API_URL = (
  (import.meta as ImportMeta & {
    env?: { VITE_API_URL?: string };
  }).env?.VITE_API_URL || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const text = await response.text();
    throw new Error(
      `Erreur HTTP ${response.status}: ${text || response.statusText}`,
    );
  }

  return response.json() as Promise<T>;
}

export async function getBackendStatus(): Promise<BackendStatus> {
  let response: Response;

  try {
    response = await fetch(`${API_URL}/status`);
  } catch {
    throw new Error(
      `Connexion impossible au backend : ${API_URL}. Vérifie que FastAPI est démarré.`,
    );
  }

  return handleResponse<BackendStatus>(response);
}

export async function askAuditRAG(
  question: string,
  history: ChatMessage[],
): Promise<AuditResult> {
  const payload = {
    question,
    history: history
      .filter(
        (message) =>
          message.role === "user" || message.role === "assistant",
      )
      .slice(-8)
      .map((message) => ({
        role: message.role,
        content: message.content,
      })),
  };

  let response: Response;

  try {
    response = await fetch(`${API_URL}/ask`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new Error(
      `Connexion impossible au backend : ${API_URL}. Vérifie que FastAPI est démarré.`,
    );
  }

  return handleResponse<AuditResult>(response);
}
