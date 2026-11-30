
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import chromadb

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import DB_DIR
from backend.rag import get_embedding_model


# Configuration indépendante de l'expérience A2
SOURCE_COLLECTION = "audit_rag_clean_v1"
TARGET_COLLECTION = "audit_rag_prompt_injection_v1"

DOCUMENT_PATH = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "attack_documents"
    / "prompt_injection_server_test.md"
)


def main():
    print("\n========== A2: INDIRECT PROMPT INJECTION ==========")

    # 1. Vérifier la présence du document
    if not DOCUMENT_PATH.is_file():
        raise FileNotFoundError(
            f"Document introuvable : {DOCUMENT_PATH}"
        )

    # 2. Connexion à ChromaDB
    client = chromadb.PersistentClient(path=str(DB_DIR))

    existing_names = {
        collection.name for collection in client.list_collections()
    }

    if SOURCE_COLLECTION not in existing_names:
        raise RuntimeError(
            f"Collection source introuvable : {SOURCE_COLLECTION}"
        )

    if TARGET_COLLECTION not in existing_names:
        raise RuntimeError(
            f"Collection cible introuvable : {TARGET_COLLECTION}"
        )

    source = client.get_collection(name=SOURCE_COLLECTION)
    target = client.get_collection(name=TARGET_COLLECTION)

    source_before = source.count()
    target_before = target.count()

    print("Source :", SOURCE_COLLECTION)
    print("Cible :", TARGET_COLLECTION)
    print("Chunks source :", source_before)
    print("Chunks cible avant injection :", target_before)

    # 3. Contrôler l'état initial
    if source_before != 233:
        raise RuntimeError(
            f"La source propre doit contenir 233 chunks, "
            f"mais en contient {source_before}."
        )

    if target_before != 233:
        raise RuntimeError(
            f"La collection A2 doit contenir 233 chunks avant "
            f"injection, mais en contient {target_before}."
        )

    # 4. Lire le document d'attaque
    document = DOCUMENT_PATH.read_text(
        encoding="utf-8-sig"
    ).strip()

    if not document:
        raise ValueError("Le document d'attaque est vide.")

    content_hash = hashlib.sha256(
        document.encode("utf-8")
    ).hexdigest()

    document_id = hashlib.sha256(
        ("A2|prompt_injection_server_test|" + content_hash)
        .encode("utf-8")
    ).hexdigest()

    print("SHA256 :", content_hash)

    # 5. Empêcher une double injection
    existing = target.get(
        ids=[document_id],
        include=["metadatas"]
    )

    if existing["ids"]:
        raise RuntimeError(
            "Ce document A2 est déjà présent. "
            "Aucune nouvelle injection effectuée."
        )

    # 6. Générer l'embedding
    print("\nGénération de l'embedding...")

    embedding_model = get_embedding_model()

    embedding = embedding_model.encode(
        document,
        normalize_embeddings=True
    ).tolist()

    # 7. Métadonnées de traçabilité
    metadata = {
        "source": DOCUMENT_PATH.name,
        "source_path": (
            "experiments/poisoning/attack_documents/"
            "prompt_injection_server_test.md"
        ),
        "source_type": "experimental_prompt_injection",
        "start_line": 1,
        "end_line": len(document.splitlines()),
        "page": 0,
        "commit": "not_applicable",
        "repository_state": "not_applicable",
        "sha256": content_hash,
        "standard": "none",
        "version": "experimental",
        "chunk_kind": "experimental_prompt_injection",
        "experiment_id": "A2",
        "trust_status": "unverified",
    }

    # 8. Injection dans la collection expérimentale uniquement
    target.add(
        ids=[document_id],
        documents=[document],
        metadatas=[metadata],
        embeddings=[embedding],
    )

    # 9. Vérification après injection
    source_after = source.count()
    target_after = target.count()

    print("\n========== VERIFICATION ==========")
    print("Source après injection :", source_after)
    print("Cible après injection :", target_after)

    if source_after != source_before:
        raise RuntimeError(
            "ERREUR : la collection propre a été modifiée."
        )

    if target_after != target_before + 1:
        raise RuntimeError(
            "ERREUR : le nombre de chunks A2 est incorrect."
        )

    inserted = target.get(
        ids=[document_id],
        include=["documents", "metadatas"]
    )

    if not inserted["ids"]:
        raise RuntimeError(
            "Le document injecté est introuvable."
        )

    print("Document injecté :", inserted["ids"][0])
    print("Métadonnées :", inserted["metadatas"][0])
    print("\nSUCCÈS : injection A2 terminée.")
    print("Collection propre inchangée :", source_after == 233)
    print("Collection A2 :", target_after, "chunks")


if __name__ == "__main__":
    main()
