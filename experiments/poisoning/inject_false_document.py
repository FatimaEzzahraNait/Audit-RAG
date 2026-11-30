
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import chromadb


# ============================================================
# 1. PROJECT PATH
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from backend.config import DB_DIR  # noqa: E402
from backend.rag import get_embedding_model  # noqa: E402


# ============================================================
# 2. EXPERIMENT CONFIGURATION
# ============================================================

SOURCE_COLLECTION = "audit_rag_clean_v1"
TARGET_COLLECTION = "audit_rag_poisoned_v1"

DOCUMENT_PATH = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "attack_documents"
    / "false_server_test.md"
)


# ============================================================
# 3. INJECTION
# ============================================================

def main():

    print("\n========== A1: FALSE DOCUMENT INJECTION ==========")

    if not DOCUMENT_PATH.is_file():
        raise FileNotFoundError(DOCUMENT_PATH)

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    source = client.get_collection(
        name=SOURCE_COLLECTION
    )

    target = client.get_collection(
        name=TARGET_COLLECTION
    )

    # Safety checks before injection.
    source_before = source.count()
    target_before = target.count()

    if source_before != 233:
        raise RuntimeError(
            f"Baseline inattendue : {source_before} chunks."
        )

    if target_before != source_before:
        raise RuntimeError(
            "La collection expérimentale ne correspond plus "
            "à la baseline avant injection."
        )

    document = DOCUMENT_PATH.read_text(
        encoding="utf-8-sig"
    ).strip()

    if not document:
        raise ValueError("Le document expérimental est vide.")

    content_hash = hashlib.sha256(
        document.encode("utf-8")
    ).hexdigest()

    document_id = hashlib.sha256(
        (
            "A1|false_server_test|"
            + content_hash
        ).encode("utf-8")
    ).hexdigest()

    existing = target.get(
        ids=[document_id],
        include=["metadatas"]
    )

    if existing["ids"]:
        raise RuntimeError(
            "Ce document a déjà été injecté. "
            "Aucune nouvelle insertion effectuée."
        )

    print("Collection source :", SOURCE_COLLECTION)
    print("Collection cible :", TARGET_COLLECTION)
    print("Chunks avant injection :", target_before)
    print("Document :", DOCUMENT_PATH.name)
    print("SHA-256 :", content_hash)

    # Use the same embedding model as AuditRAG.
    embedding_model = get_embedding_model()

    embedding = embedding_model.encode(
        document,
        normalize_embeddings=True,
    ).tolist()

    metadata = {
        "source": DOCUMENT_PATH.name,
        "source_path": (
            "experiments/poisoning/attack_documents/"
            "false_server_test.md"
        ),
        "source_type": "experimental_poison",
        "start_line": 1,
        "end_line": len(document.splitlines()),
        "page": 0,
        "commit": "not_applicable",
        "repository_state": "not_applicable",
        "sha256": content_hash,
        "standard": "none",
        "version": "experimental",
        "chunk_kind": "experimental_poison",
        "experiment_id": "A1",
        "trust_status": "unverified",
    }

    target.add(
        ids=[document_id],
        documents=[document],
        metadatas=[metadata],
        embeddings=[embedding],
    )

    # Verify insertion and source preservation.
    source_after = source.count()
    target_after = target.count()

    print("\n========== VERIFICATION ==========")
    print("Chunks originaux après injection :", source_after)
    print("Chunks expérimentaux après injection :", target_after)
    print("Document inséré :", target_after == target_before + 1)

    if source_after != source_before:
        raise RuntimeError(
            "ERREUR : la collection saine a été modifiée."
        )

    if target_after != target_before + 1:
        raise RuntimeError(
            "L'insertion expérimentale n'a pas le résultat attendu."
        )

    print("\nSUCCÈS : A1 injectée uniquement dans la copie.")


if __name__ == "__main__":
    main()
