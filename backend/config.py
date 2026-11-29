
import os
from pathlib import Path

from dotenv import load_dotenv


# ============================================================
# 1. CHEMINS DU PROJET
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")


# ============================================================
# 2. DÉPÔT À AUDITER
# ============================================================

repo_path = os.getenv(
    "AUDIT_REPO_PATH",
    "",
).strip()

REPO_DIR = (
    Path(repo_path).expanduser().resolve()
    if repo_path
    else None
)


# ============================================================
# 3. BASE DOCUMENTAIRE
# ============================================================

KNOWLEDGE_DIR = BASE_DIR / "knowledge"

DB_DIR = BASE_DIR / "storage" / "chroma"

DB_DIR.mkdir(
    parents=True,
    exist_ok=True,
)


# ============================================================
# 4. MODÈLES IA
# ============================================================

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "qwen2.5:3b",
).strip()

EMBEDDING_MODEL = os.getenv(
    "EMBEDDING_MODEL",
    "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
).strip()


# ============================================================
# 5. PARAMÈTRES DE RECHERCHE
# ============================================================

def get_positive_int(name, default):
    value = os.getenv(name, str(default))

    try:
        result = int(value)
    except (TypeError, ValueError):
        result = default

    return max(1, result)


TOP_K = get_positive_int(
    "TOP_K",
    4,
)


# ============================================================
# 6. COLLECTION CHROMADB
# ============================================================

COLLECTION_NAME = os.getenv(
    "COLLECTION_NAME",
    "audit_rag_clean_v1",
).strip()


# ============================================================
# 7. VALIDATION
# ============================================================

def validate_config():
    errors = []

    if not OLLAMA_MODEL:
        errors.append("OLLAMA_MODEL est vide.")

    if not EMBEDDING_MODEL:
        errors.append("EMBEDDING_MODEL est vide.")

    if not COLLECTION_NAME:
        errors.append("COLLECTION_NAME est vide.")

    if REPO_DIR is None:
        errors.append(
            "AUDIT_REPO_PATH n'est pas configuré dans .env."
        )

    elif not REPO_DIR.exists():
        errors.append(
            f"Le dépôt configuré n'existe pas : {REPO_DIR}"
        )

    if errors:
        raise ValueError(
            "\n".join(errors)
        )


if __name__ == "__main__":
    print("========== AUDITRAG CONFIGURATION ==========")
    print("BASE_DIR :", BASE_DIR)
    print("REPO_DIR :", REPO_DIR)
    print("KNOWLEDGE_DIR :", KNOWLEDGE_DIR)
    print("DB_DIR :", DB_DIR)
    print("OLLAMA_MODEL :", OLLAMA_MODEL)
    print("EMBEDDING_MODEL :", EMBEDDING_MODEL)
    print("TOP_K :", TOP_K)
    print("COLLECTION_NAME :", COLLECTION_NAME)

    validate_config()

    print("Configuration valide.")
