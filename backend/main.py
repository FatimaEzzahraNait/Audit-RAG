
import logging
import chromadb

from typing import Literal, Optional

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

# SQLite conversation management
from backend.chat_db import (
    init_db,
    create_conversation,
    list_conversations,
    get_conversation,
    get_chat_history,
    save_message,
    rename_conversation,
    delete_conversation,
)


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
    version="2.1.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)


# ============================================================
# 2. INITIALISATION SQLITE
# ============================================================

@app.on_event("startup")
def startup_event():
    init_db()
    logger.info("Base SQLite des conversations initialisée.")


# ============================================================
# 3. MODÈLES DES REQUÊTES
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

    # Identifiant de la conversation à poursuivre.
    # Facultatif pour garder la compatibilité temporaire
    # avec l'ancien frontend.
    conversation_id: Optional[str] = None

    # Ancien historique envoyé par le frontend.
    # Conservé temporairement pour la migration.
    history: list[HistoryMessage] = Field(
        default_factory=list,
    )


class ConversationCreateRequest(BaseModel):
    title: Optional[str] = Field(
        default=None,
        max_length=100,
    )


class ConversationRenameRequest(BaseModel):
    title: str = Field(
        min_length=1,
        max_length=100,
    )


# ============================================================
# 4. ROUTE D'ACCUEIL
# ============================================================

@app.get("/")
def home():
    return {
        "application": "AuditRAG DevSecOps",
        "version": "2.1.0",
        "message": "API disponible",
        "features": [
            "general_questions",
            "document_search",
            "devsecops_audit",
            "conversation_history",
            "hybrid_retrieval",
            "persistent_conversations",
        ],
    }


# ============================================================
# 5. VÉRIFICATION DE L'API
# ============================================================

@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "backend",
    }


# ============================================================
# 6. ÉTAT DE LA BASE DOCUMENTAIRE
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
# 7. GESTION DES CONVERSATIONS
# ============================================================

@app.post("/conversations")
def new_conversation(
    request: ConversationCreateRequest
):
    title = (
        request.title.strip()
        if request.title and request.title.strip()
        else "Nouvelle conversation"
    )

    conversation = create_conversation(title=title)

    logger.info(
        "Conversation créée : %s",
        conversation["id"],
    )

    return conversation


@app.get("/conversations")
def get_conversations():
    return list_conversations()


@app.get("/conversations/{conversation_id}")
def get_conversation_endpoint(
    conversation_id: str
):
    conversation = get_conversation(conversation_id)

    if conversation is None:
        raise HTTPException(
            status_code=404,
            detail="Conversation introuvable.",
        )

    return conversation


@app.patch("/conversations/{conversation_id}")
def rename_conversation_endpoint(
    conversation_id: str,
    request: ConversationRenameRequest,
):
    new_title = request.title.strip()

    if not new_title:
        raise HTTPException(
            status_code=422,
            detail="Le titre ne peut pas être vide.",
        )

    updated = rename_conversation(
        conversation_id,
        new_title,
    )

    if not updated:
        raise HTTPException(
            status_code=404,
            detail="Conversation introuvable.",
        )

    return {
        "id": conversation_id,
        "title": new_title,
        "message": "Conversation renommée.",
    }


@app.delete("/conversations/{conversation_id}")
def delete_conversation_endpoint(
    conversation_id: str
):
    deleted = delete_conversation(conversation_id)

    if not deleted:
        raise HTTPException(
            status_code=404,
            detail="Conversation introuvable.",
        )

    return {
        "message": "Conversation supprimée.",
        "id": conversation_id,
    }


# ============================================================
# 8. QUESTION AU MOTEUR RAG + PERSISTANCE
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
        # ----------------------------------------------------
        # A. Récupérer ou créer la conversation
        # ----------------------------------------------------

        conversation_id = request.conversation_id

        if conversation_id:

            conversation = get_conversation(
                conversation_id
            )

            if conversation is None:
                raise HTTPException(
                    status_code=404,
                    detail="Conversation introuvable.",
                )

            # Le backend devient la source de vérité
            # pour l'historique de cette conversation.
            history = get_chat_history(
                conversation_id,
                limit=8,
            )

        else:
            # Compatibilité temporaire avec l'ancien frontend.
            # S'il n'envoie pas d'identifiant, on crée
            # une conversation automatiquement.
            conversation = create_conversation()

            conversation_id = conversation["id"]

            history = []

            for message in request.history[-8:]:
                if hasattr(message, "model_dump"):
                    history.append(message.model_dump())
                else:
                    history.append(message.dict())

        logger.info(
            "Question reçue | conversation=%s | historique=%d",
            conversation_id,
            len(history),
        )

        # ----------------------------------------------------
        # B. Appeler le moteur RAG
        # ----------------------------------------------------

        result = ask_rag(
            question=question,
            history=history,
        )

        if not isinstance(result, dict):
            logger.error(
                "ask_rag() a renvoyé un résultat invalide."
            )

            raise HTTPException(
                status_code=500,
                detail="Format de réponse du moteur RAG invalide.",
            )

        # ----------------------------------------------------
        # C. Extraire la réponse textuelle
        # ----------------------------------------------------

        answer = result.get("answer")

        if not isinstance(answer, str):
            logger.error(
                "La réponse RAG ne contient pas de champ 'answer'."
            )

            raise HTTPException(
                status_code=500,
                detail="Réponse du moteur RAG invalide.",
            )

        # ----------------------------------------------------
        # D. Sauvegarder les messages
        # ----------------------------------------------------

        # Stocker la question de l'utilisateur.
        save_message(
            conversation_id=conversation_id,
            role="user",
            content=question,
        )

        # Garder les informations complémentaires du RAG
        # comme metadata du message assistant.
        metadata = {
            key: value
            for key, value in result.items()
            if key != "answer"
        }

        # Stocker la réponse de l'assistant.
        save_message(
            conversation_id=conversation_id,
            role="assistant",
            content=answer,
            metadata=metadata,
        )

        logger.info(
            "Échange sauvegardé | conversation=%s",
            conversation_id,
        )

        # ----------------------------------------------------
        # E. Retourner le résultat au frontend
        # ----------------------------------------------------

        result["conversation_id"] = conversation_id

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
