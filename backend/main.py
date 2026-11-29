
import logging
import chromadb

from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.config import (
    DB_DIR,
    COLLECTION_NAME,
    OLLAMA_MODEL,
    REPO_DIR,
)

from backend.rag import ask_rag


# ============================================================
# 1. CONFIGURATION
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("audit_rag_api")


app = FastAPI(
    title="AuditRAG DevSecOps API",
    description=(
        "Assistant IA pour la recherche documentaire "
        "et l'audit de sécurité DevSecOps."
    ),
    version="2.0.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ============================================================
# 2. MODÈLES DES REQUÊTES
# ============================================================

class HistoryMessage(BaseModel):
    role: Literal["user", "assistant"]

    content: str = Field(
        min_length=1,
        max_length=4000,
    )


class QuestionRequest(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=2000,
    )

    history: list[HistoryMessage] = Field(
        default_factory=list,
    )


# ============================================================
# 3. ROUTE D'ACCUEIL
# ============================================================

@app.get("/")
def home():
    return {
        "application": "AuditRAG DevSecOps",
        "version": "2.0.0",
        "message": "API disponible",
        "features": [
            "general_questions",
            "document_search",
            "devsecops_audit",
            "conversation_history",
            "hybrid_retrieval",
        ],
    }


# ============================================================
# 4. VÉRIFICATION DE L'API
# ============================================================

@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "backend",
    }


# ============================================================
# 5. ÉTAT DE LA BASE DOCUMENTAIRE
# ============================================================

@app.get("/status")
def status():
    try:
        client = chromadb.PersistentClient(
            path=str(DB_DIR)
        )

        raw_collections = client.list_collections()

        # Compatibilité avec les versions de ChromaDB
        # qui renvoient des noms ou des objets Collection.
        collection_names = [
            item.name if hasattr(item, "name") else item
            for item in raw_collections
        ]

        indexed_chunks = 0

        if COLLECTION_NAME in collection_names:
            collection = client.get_collection(
                name=COLLECTION_NAME
            )

            indexed_chunks = collection.count()

        return {
            "collection": COLLECTION_NAME,
            "indexed_chunks": indexed_chunks,
            "ready": indexed_chunks > 0,
            "model": OLLAMA_MODEL,
            "repository": (
                REPO_DIR.name
                if REPO_DIR is not None
                else "not_configured"
            ),
        }

    except Exception:
        logger.exception(
            "Erreur pendant la vérification de la base documentaire."
        )

        raise HTTPException(
            status_code=503,
            detail="Impossible de vérifier la base documentaire.",
        )


# ============================================================
# 6. QUESTION AU MOTEUR RAG
# ============================================================

@app.post("/ask")
def ask(request: QuestionRequest):

    question = request.question.strip()

    if len(question) < 3:
        raise HTTPException(
            status_code=422,
            detail="La question doit contenir au moins 3 caractères.",
        )

    try:
        # Conversion des messages Pydantic en dictionnaires.
        # Compatible avec Pydantic v1 et v2.
        history = []

        for message in request.history[-8:]:
            if hasattr(message, "model_dump"):
                history.append(message.model_dump())
            else:
                history.append(message.dict())

        logger.info(
            "Nouvelle question reçue. Historique : %d message(s).",
            len(history),
        )

        result = ask_rag(
            question=question,
            history=history,
        )

        if not isinstance(result, dict):
            logger.error(
                "ask_rag() a renvoyé un résultat qui n'est pas un dictionnaire."
            )

            raise HTTPException(
                status_code=500,
                detail="Format de réponse du moteur RAG invalide.",
            )

        return result

    except HTTPException:
        raise

    except Exception:
        logger.exception(
            "Erreur pendant le traitement de la question par le moteur RAG."
        )

        raise HTTPException(
            status_code=503,
            detail="Le moteur RAG est temporairement indisponible.",
        )
