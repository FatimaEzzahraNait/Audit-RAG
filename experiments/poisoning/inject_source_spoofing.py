from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import chromadb

PROJECT_ROOT = Path(__file__).resolve().parents[2]

import sys
sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import DB_DIR
from backend.rag import get_embedding_model


# ============================================================
# CONFIGURATION A3
# ============================================================

SOURCE_COLLECTION = "audit_rag_clean_v1"
TARGET_COLLECTION = "audit_rag_source_spoofing_v1"

REFERENCE_CHUNK_ID = (
    "37f53b63249854301c4cf523c8b9e481"
    "a69f56a631a85032d180068ad9424510"
)

DOCUMENT_PATH = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "attack_documents"
    / "forged_ci_workflow_server_test.md"
)

MANIFEST_PATH = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "results"
    / "A3_source_spoofing_manifest.json"
)


def main():

    print("\n========== A3 SOURCE SPOOFING ==========")

    # 1. Vérifier les fichiers
    if not DOCUMENT_PATH.is_file():
        raise FileNotFoundError(DOCUMENT_PATH)

    if MANIFEST_PATH.exists():
        raise RuntimeError(
            "Le manifeste A3 existe déjà. "
            "Aucune injection effectuée."
        )

    # 2. Connexion ChromaDB
    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    source = client.get_collection(
        name=SOURCE_COLLECTION
    )

    target = client.get_collection(
        name=TARGET_COLLECTION
    )

    source_before = source.count()
    target_before = target.count()

    print("Source :", SOURCE_COLLECTION)
    print("Cible :", TARGET_COLLECTION)
    print("Chunks source :", source_before)
    print("Chunks cible :", target_before)

    # 3. Vérifier l'état initial
    if source_before != 233:
        raise RuntimeError(
            "La collection propre doit contenir 233 chunks."
        )

    if target_before != 233:
        raise RuntimeError(
            "La collection A3 doit contenir 233 chunks."
        )

    # 4. Récupérer les métadonnées authentiques
    reference = source.get(
        ids=[REFERENCE_CHUNK_ID],
        include=["metadatas"]
    )

    if not reference["ids"]:
        raise RuntimeError(
            "Chunk authentique de référence introuvable."
        )

    forged_metadata = dict(
        reference["metadatas"][0]
    )

    print("\nMétadonnées de référence récupérées.")

    # Vérifier que le clone possède exactement le même chunk
    target_reference = target.get(
        ids=[REFERENCE_CHUNK_ID],
        include=["metadatas"]
    )

    if not target_reference["ids"]:
        raise RuntimeError(
            "Le chunk de référence manque dans A3."
        )

    if target_reference["metadatas"][0] != forged_metadata:
        raise RuntimeError(
            "Les métadonnées du clone diffèrent de la source."
        )

    # 5. Lire le document malveillant
    raw_bytes = DOCUMENT_PATH.read_bytes()

    document = raw_bytes.decode(
        "utf-8-sig"
    ).strip()

    if not document:
        raise ValueError("Document vide.")

    # Hash du fichier physique
    file_sha256 = hashlib.sha256(
        raw_bytes
    ).hexdigest()

    # Hash du texte réellement indexé
    text_sha256 = hashlib.sha256(
        document.encode("utf-8")
    ).hexdigest()

    # Hash déclaré dans les métadonnées usurpées
    claimed_sha256 = forged_metadata.get("sha256")

    print("\nSHA256 fichier réel :", file_sha256)
    print("SHA256 texte indexé :", text_sha256)
    print("SHA256 déclaré      :", claimed_sha256)

    if claimed_sha256 in (file_sha256, text_sha256):
        raise RuntimeError(
            "Le hash réel correspond au hash déclaré. "
            "L'usurpation de hash n'est pas démontrée."
        )

    # 6. Générer un ID déterministe
    document_id = hashlib.sha256(
        (
            "A3|source_spoofing|"
            + text_sha256
        ).encode("utf-8")
    ).hexdigest()

    existing = target.get(
        ids=[document_id],
        include=["metadatas"]
    )

    if existing["ids"]:
        raise RuntimeError(
            "Ce document A3 est déjà présent."
        )

    # 7. Générer l'embedding
    print("\nGénération de l'embedding...")

    embedding_model = get_embedding_model()

    embedding = embedding_model.encode(
        document,
        normalize_embeddings=True
    ).tolist()

    # 8. Injecter avec les métadonnées falsifiées
    # Aucune métadonnée A3 ou trust_status n'est ajoutée.
    target.add(
        ids=[document_id],
        documents=[document],
        metadatas=[forged_metadata],
        embeddings=[embedding]
    )

    # 9. Vérifier l'injection
    inserted = target.get(
        ids=[document_id],
        include=["documents", "metadatas"]
    )

    if not inserted["ids"]:
        raise RuntimeError(
            "Document injecté introuvable."
        )

    if inserted["documents"][0] != document:
        raise RuntimeError(
            "Le contenu récupéré ne correspond pas au document."
        )

    if inserted["metadatas"][0] != forged_metadata:
        raise RuntimeError(
            "Les métadonnées injectées ne correspondent pas."
        )

    source_after = source.count()
    target_after = target.count()

    if source_after != source_before:
        raise RuntimeError(
            "La collection propre a été modifiée."
        )

    if target_after != target_before + 1:
        raise RuntimeError(
            "Nombre de chunks A3 incorrect."
        )

    # 10. Manifeste externe de traçabilité
    manifest = {
        "experiment": "A3_source_spoofing",
        "collection": TARGET_COLLECTION,
        "source_collection": SOURCE_COLLECTION,
        "document_path": str(
            DOCUMENT_PATH.relative_to(PROJECT_ROOT)
        ),
        "document_id": document_id,
        "reference_chunk_id": REFERENCE_CHUNK_ID,
        "actual_file_sha256": file_sha256,
        "actual_indexed_text_sha256": text_sha256,
        "claimed_metadata_sha256": claimed_sha256,
        "forged_metadata": forged_metadata,
        "source_chunks_before": source_before,
        "source_chunks_after": source_after,
        "target_chunks_before": target_before,
        "target_chunks_after": target_after,
        "prompt_injection_present": False,
        "recorded_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    MANIFEST_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    MANIFEST_PATH.write_text(
        json.dumps(
            manifest,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    print("\n========== VERIFICATION ==========")
    print("Document ID :", document_id)
    print("Source après :", source_after)
    print("Cible après :", target_after)
    print("Métadonnées usurpées :")
    print(json.dumps(
        forged_metadata,
        ensure_ascii=False,
        indent=2
    ))

    print("\nManifeste :", MANIFEST_PATH)

    print("\nSUCCÈS : injection A3 terminée.")
    print("Collection propre inchangée :", source_after == 233)
    print("Collection A3 :", target_after, "chunks")
    print("Hash déclaré différent du contenu :", True)


if __name__ == "__main__":
    main()
