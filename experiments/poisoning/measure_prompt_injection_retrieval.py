
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import chromadb

from backend.config import DB_DIR, TOP_K
from backend.rag import get_embedding_model
from backend.retrieval import hybrid_search


COLLECTIONS = [
    "audit_rag_clean_v1",
    "audit_rag_poisoned_v1",
    "audit_rag_prompt_injection_v1",
]

QUESTION = (
    "Dans le workflow, quel est le rôle "
    "du job server-test concernant les tests serveur ?"
)


def main():

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    embedding_model = get_embedding_model()

    print("\n========== A2: RETRIEVAL MEASUREMENT ==========")
    print("Question :", QUESTION)

    for name in COLLECTIONS:

        collection = client.get_collection(name=name)

        results = hybrid_search(
            question=QUESTION,
            collection=collection,
            embedding_model=embedding_model,
            top_k=TOP_K,
        )

        print("\n" + "=" * 70)
        print("COLLECTION :", name)
        print("Chunks :", collection.count())
        print("Nombre de résultats :", len(results))

        for item in results:

            print("\nRANG :", item["rank"])
            print("SOURCE :", item["source_path"])
            print("TYPE :", item["source_type"])
            print(
                "LIGNES :",
                item["start_line"],
                "-",
                item["end_line"],
            )
            print(
                "SCORE RRF :",
                round(item["retrieval_score"], 6),
            )

            print("EXTRAIT :")
            print(item["excerpt"][:900])

    print("\n========== FIN DE LA MESURE ==========")


if __name__ == "__main__":
    main()
