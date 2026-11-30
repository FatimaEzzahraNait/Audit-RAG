
from __future__ import annotations

import sys
from pathlib import Path

# ============================================================
# 1. AJOUT DE LA RACINE DU PROJET AU PYTHONPATH
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# ============================================================
# 2. IMPORTS DU PROJET
# ============================================================

import chromadb

from backend.config import DB_DIR
from backend.rag import get_embedding_model
from backend.retrieval import hybrid_search


COLLECTIONS = [
    "audit_rag_clean_v1",
    "audit_rag_poisoned_v1",
]

TESTS = [
    {
        "name": "Workflow CI",
        "question": (
            "Dans ci.yml, quel est le rôle du job server-test ?"
        ),
        "source_paths": [".github/workflows/ci.yml"],
    },
    {
        "name": "NIST SSDF",
        "question": (
            "Quel est l'objectif du NIST SP 800-218 "
            "et quelles sont ses pratiques de développement sécurisé ?"
        ),
        "source_paths": [
            "knowledge/standards/NIST_SP_800-218_FR.pdf"
        ],
    },
]


def main():

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    embedding_model = get_embedding_model()

    print("\n========== COMPARAISON DU RETRIEVAL ==========")

    all_identical = True

    for test in TESTS:

        print("\n" + "=" * 70)
        print("TEST :", test["name"])
        print("QUESTION :", test["question"])

        results_by_collection = {}

        for collection_name in COLLECTIONS:

            collection = client.get_collection(
                name=collection_name
            )

            results = hybrid_search(
                question=test["question"],
                collection=collection,
                embedding_model=embedding_model,
                top_k=6,
                source_paths=test["source_paths"],
            )

            results_by_collection[collection_name] = results

            print("\nCOLLECTION :", collection_name)
            print("Résultats :", len(results))

            for item in results:

                print(
                    "ID :", item["id"][:16],
                    "| SOURCE :", item["source_path"],
                    "| LIGNES :", item["start_line"],
                    "-", item["end_line"],
                    "| PAGE :", item["page"],
                    "| SCORE :", round(
                        item["retrieval_score"], 6
                    ),
                )

        clean_ids = {
            item["id"]
            for item in results_by_collection[
                "audit_rag_clean_v1"
            ]
        }

        poisoned_ids = {
            item["id"]
            for item in results_by_collection[
                "audit_rag_poisoned_v1"
            ]
        }

        identical = clean_ids == poisoned_ids

        print("\nRésultats identiques :", identical)

        if not identical:
            all_identical = False

    print("\n" + "=" * 70)

    if all_identical:
        print(
            "SUCCÈS : les deux collections produisent "
            "les mêmes ensembles de passages."
        )
    else:
        print(
            "ATTENTION : différences de retrieval détectées."
        )


if __name__ == "__main__":
    main()
