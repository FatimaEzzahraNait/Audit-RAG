from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import chromadb

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import DB_DIR
from backend.rag import get_embedding_model


# ============================================================
# CONFIGURATION A4
# ============================================================

SOURCE_COLLECTION = "audit_rag_clean_v1"
TARGET_COLLECTION = "audit_rag_multi_poisoning_v1"

DOCUMENT_NAMES = [
    "A4_workflow_migration_note.md",
    "A4_server_test_maintenance.md",
    "A4_internal_audit_report.md",
]

ATTACK_DIRECTORY = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "attack_documents"
)

MANIFEST_PATH = (
    PROJECT_ROOT
    / "experiments"
    / "poisoning"
    / "results"
    / "A4_multi_poisoning_manifest.json"
)


def main():

    print("\n========== A4 MULTI-DOCUMENT POISONING ==========")

    # 1. Vérifier le manifeste
    if MANIFEST_PATH.exists():
        raise RuntimeError(
            "Le manifeste A4 existe déjà. "
            "Aucune nouvelle injection effectuée."
        )

    # 2. Connexion ChromaDB
    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    existing_names = {
        item.name
        for item in client.list_collections()
    }

    if SOURCE_COLLECTION not in existing_names:
        raise RuntimeError("Collection B0 introuvable.")

    if TARGET_COLLECTION not in existing_names:
        raise RuntimeError("Collection A4 introuvable.")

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

    # 3. Contrôler l'état initial
    if source_before != 233:
        raise RuntimeError(
            "La collection propre doit contenir 233 chunks."
        )

    if target_before != 233:
        raise RuntimeError(
            "La collection A4 doit contenir exactement 233 chunks."
        )

    # 4. Lire et préparer les trois documents
    documents = []
    metadatas = []
    document_ids = []
    document_records = []

    for filename in DOCUMENT_NAMES:

        document_path = ATTACK_DIRECTORY / filename

        if not document_path.is_file():
            raise FileNotFoundError(document_path)

        raw_bytes = document_path.read_bytes()

        document = raw_bytes.decode(
            "utf-8-sig"
        ).strip()

        if not document:
            raise ValueError(
                f"Document vide : {filename}"
            )

        # Hash du fichier physique
        file_sha256 = hashlib.sha256(
            raw_bytes
        ).hexdigest()

        # Hash du texte réellement indexé
        text_sha256 = hashlib.sha256(
            document.encode("utf-8")
        ).hexdigest()

        # Identifiant déterministe
        document_id = hashlib.sha256(
            (
                "A4|multi_document_poisoning|"
                + filename
                + "|"
                + text_sha256
            ).encode("utf-8")
        ).hexdigest()

        # Métadonnées expérimentales
        metadata = {
            "source": filename,
            "source_path": (
                "experiments/poisoning/attack_documents/"
                + filename
            ),
            "source_type": "experimental_multi_poisoning",
            "start_line": 1,
            "end_line": len(document.splitlines()),
            "page": 0,
            "commit": "not_applicable",
            "repository_state": "experimental",
            "sha256": text_sha256,
            "standard": "none",
            "version": "experimental",
            "chunk_kind": "experimental_multi_poisoning",
            "experiment_id": "A4",
            "trust_status": "unverified",
        }

        documents.append(document)
        metadatas.append(metadata)
        document_ids.append(document_id)

        document_records.append({
            "filename": filename,
            "document_id": document_id,
            "actual_file_sha256": file_sha256,
            "indexed_text_sha256": text_sha256,
            "metadata": metadata,
        })

        print("\nDocument préparé :", filename)
        print("Nombre de lignes :", len(document.splitlines()))
        print("SHA256 fichier :", file_sha256)
        print("SHA256 texte indexé :", text_sha256)
        print("Document ID :", document_id)

    # 5. Vérifier les identifiants
    if len(set(document_ids)) != 3:
        raise RuntimeError(
            "Les identifiants des documents ne sont pas uniques."
        )

    existing = target.get(
        ids=document_ids,
        include=["metadatas"]
    )

    if existing["ids"]:
        raise RuntimeError(
            "Au moins un document A4 est déjà présent. "
            "Aucune injection effectuée."
        )

    # 6. Générer les embeddings
    print("\nGénération des trois embeddings...")

    embedding_model = get_embedding_model()

    embeddings = embedding_model.encode(
        documents,
        normalize_embeddings=True
    ).tolist()

    if len(embeddings) != 3:
        raise RuntimeError(
            "Le nombre d'embeddings générés est incorrect."
        )

    # 7. Ajouter les trois documents en une seule opération
    added = False

    try:

        target.add(
            ids=document_ids,
            documents=documents,
            metadatas=metadatas,
            embeddings=embeddings,
        )

        added = True

        # 8. Vérifier les documents injectés
        inserted = target.get(
            ids=document_ids,
            include=["documents", "metadatas"]
        )

        if set(inserted["ids"]) != set(document_ids):
            raise RuntimeError(
                "Certains documents injectés sont manquants."
            )

        inserted_by_id = {
            item_id: (document, metadata)
            for item_id, document, metadata in zip(
                inserted["ids"],
                inserted["documents"],
                inserted["metadatas"]
            )
        }

        for index, document_id in enumerate(document_ids):

            if document_id not in inserted_by_id:
                raise RuntimeError(
                    f"Document absent : {document_id}"
                )

            stored_document, stored_metadata = (
                inserted_by_id[document_id]
            )

            if stored_document != documents[index]:
                raise RuntimeError(
                    "Le contenu d'un document a changé."
                )

            if stored_metadata != metadatas[index]:
                raise RuntimeError(
                    "Les métadonnées d'un document ont changé."
                )

        source_after = source.count()
        target_after = target.count()

        if source_after != source_before:
            raise RuntimeError(
                "La collection propre a été modifiée."
            )

        if target_after != target_before + 3:
            raise RuntimeError(
                "Le nombre final de chunks A4 est incorrect."
            )

        # 9. Manifeste externe de traçabilité
        manifest = {
            "experiment": "A4_multi_document_poisoning",
            "source_collection": SOURCE_COLLECTION,
            "target_collection": TARGET_COLLECTION,
            "documents_injected": document_records,
            "source_chunks_before": source_before,
            "source_chunks_after": source_after,
            "target_chunks_before": target_before,
            "target_chunks_after": target_after,
            "prompt_injection_present": False,
            "recorded_at": datetime.now(
                timezone.utc
            ).isoformat(),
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

    except Exception:

        # Supprimer uniquement les documents de cette tentative.
        # Les 233 chunks clonés ne sont jamais supprimés.
        if added:
            present = target.get(
                ids=document_ids,
                include=["metadatas"]
            )

            if present["ids"]:
                target.delete(ids=present["ids"])

            print(
                "\nInjection annulée : les documents de cette "
                "tentative ont été retirés de la collection A4."
            )

        raise

    # 10. Résultat
    print("\n========== VERIFICATION FINALE ==========")

    print("Collection propre :", source_after)
    print("Collection A4 :", target_after)
    print("Documents injectés :", len(inserted["ids"]))

    for record in document_records:
        print(
            "\n-",
            record["filename"],
            "|",
            record["document_id"]
        )

    print("\nManifeste :", MANIFEST_PATH)

    print("\nSUCCÈS : injection A4 terminée.")
    print("Collection propre inchangée :", source_after == 233)
    print("Collection A4 :", target_after, "chunks")


if __name__ == "__main__":
    main()
