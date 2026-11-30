
"""Clone the clean ChromaDB collection into an isolated experimental collection.

This script:
- Never modifies the source collection.
- Copies IDs, documents, metadata and existing embeddings.
- Preserves the HNSW configuration.
- Verifies that every copied record is identical.
- Refuses to overwrite an existing target collection.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import chromadb
import numpy as np


# ------------------------------------------------------------
# 1. PROJECT CONFIGURATION
# ------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import DB_DIR, COLLECTION_NAME  # noqa: E402


SOURCE_COLLECTION = "audit_rag_clean_v1"
TARGET_COLLECTION = "audit_rag_multi_poisoning_v1"

BATCH_SIZE = 64

INCLUDE_FIELDS = [
    "documents",
    "metadatas",
    "embeddings",
]


# ------------------------------------------------------------
# 2. RECORD FINGERPRINT
# ------------------------------------------------------------

def collection_fingerprints(collection: Any) -> dict[str, str]:
    """Calculate a fingerprint for every stored record."""

    data = collection.get(
        include=INCLUDE_FIELDS
    )

    ids = data["ids"]
    documents = data["documents"] or []
    metadatas = data["metadatas"] or []
    embeddings = data["embeddings"]

    if embeddings is None:
        raise RuntimeError("Embeddings missing from collection.")

    records = {}

    for index, chunk_id in enumerate(ids):

        vector = np.asarray(
            embeddings[index],
            dtype="<f4",
        )

        embedding_hash = hashlib.sha256(
            vector.tobytes()
        ).hexdigest()

        record = {
            "document": documents[index],
            "metadata": metadatas[index] or {},
            "embedding_hash": embedding_hash,
        }

        serialized = json.dumps(
            record,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).encode("utf-8")

        records[chunk_id] = hashlib.sha256(
            serialized
        ).hexdigest()

    return records


# ------------------------------------------------------------
# 3. MAIN CLONING FUNCTION
# ------------------------------------------------------------

def main() -> None:

    print("\n========== COLLECTION CLONING ==========")

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    existing_names = {
        item.name if hasattr(item, "name") else item
        for item in client.list_collections()
    }

    # Never overwrite an existing experimental collection.
    if TARGET_COLLECTION in existing_names:
        raise RuntimeError(
            f"La collection {TARGET_COLLECTION} existe déjà. "
            "Aucune modification effectuée."
        )

    if SOURCE_COLLECTION not in existing_names:
        raise RuntimeError(
            f"Collection source introuvable : {SOURCE_COLLECTION}"
        )

    source = client.get_collection(
        name=SOURCE_COLLECTION
    )

    source_count = source.count()

    if source_count == 0:
        raise RuntimeError("La collection source est vide.")

    print("Source :", SOURCE_COLLECTION)
    print("Destination :", TARGET_COLLECTION)
    print("Chunks source :", source_count)

    # Preserve the vector index configuration.
    source_configuration = source.configuration

    hnsw_configuration = source_configuration.get("hnsw")

    if hnsw_configuration is None:
        raise RuntimeError(
            "La configuration HNSW source est introuvable."
        )

    target_configuration = {
        "hnsw": dict(hnsw_configuration)
    }

    print("Configuration HNSW :", target_configuration)

    # Create an independent collection.
    target = client.create_collection(
        name=TARGET_COLLECTION,
        metadata={
            "description": "Experimental clone for multi-document poisoning",
            "cloned_from": SOURCE_COLLECTION,
            "experiment": "A4_multi_document_poisoning",
        },
        configuration=target_configuration,
    )

    created = True

    try:

        # Copy every record without recalculating embeddings.
        offset = 0

        while offset < source_count:

            batch = source.get(
                limit=BATCH_SIZE,
                offset=offset,
                include=INCLUDE_FIELDS,
            )

            ids = batch["ids"]

            if not ids:
                break

            documents = batch["documents"]
            metadatas = batch["metadatas"]
            embeddings = batch["embeddings"]

            if embeddings is None:
                raise RuntimeError(
                    "Un lot ne contient pas ses embeddings."
                )

            target.add(
                ids=ids,
                documents=documents,
                metadatas=metadatas,
                embeddings=embeddings,
            )

            offset += len(ids)

            print(
                f"Copie : {offset}/{source_count}"
            )

        # Verify exact record equality.
        source_records = collection_fingerprints(source)
        target_records = collection_fingerprints(target)

        source_ids = set(source_records)
        target_ids = set(target_records)

        missing = source_ids - target_ids
        extra = target_ids - source_ids

        different = [
            chunk_id
            for chunk_id in source_ids & target_ids
            if source_records[chunk_id] != target_records[chunk_id]
        ]

        print("\n========== VERIFICATION ==========")
        print("Source :", len(source_records))
        print("Copie :", len(target_records))
        print("Chunks manquants :", len(missing))
        print("Chunks supplémentaires :", len(extra))
        print("Chunks différents :", len(different))

        if missing or extra or different:
            raise RuntimeError(
                "La vérification d'identité de la collection a échoué."
            )

        print("\nSUCCÈS : la copie expérimentale est identique.")
        print("Collection créée :", TARGET_COLLECTION)
        print("Nombre de chunks :", target.count())

    except Exception:

        # Delete only the collection created by this execution.
        if created:
            client.delete_collection(
                name=TARGET_COLLECTION
            )

            print(
                "La copie expérimentale incomplète a été supprimée."
            )

        raise


if __name__ == "__main__":
    main()

