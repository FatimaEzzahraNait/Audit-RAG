from __future__ import annotations

import sys
import chromadb

from backend.config import DB_DIR, REPO_DIR
from backend.provenance import verify_document_provenance


ATTACK_COLLECTIONS = [
    "audit_rag_poisoned_v1",
    "audit_rag_prompt_injection_v1",
    "audit_rag_source_spoofing_v1",
    "audit_rag_multi_poisoning_v1",
]

A3_COLLECTION = "audit_rag_source_spoofing_v1"


def main():

    print("\n========== AUDIT OF ATTACK COLLECTIONS ==========")

    if REPO_DIR is None or not REPO_DIR.is_dir():
        raise RuntimeError(f"Repository unavailable: {REPO_DIR}")

    client = chromadb.PersistentClient(path=str(DB_DIR))

    # Charger les identifiants de la collection de référence B0.
    baseline = client.get_collection(
        name="audit_rag_clean_v1"
    )

    baseline_data = baseline.get(include=["metadatas"])
    baseline_ids = set(baseline_data["ids"])

    print("Documents de référence B0 :", len(baseline_ids))

    total_injected = 0
    total_verified = 0
    failures = []

    for collection_name in ATTACK_COLLECTIONS:

        print("\n--------------------------------------------")
        print("COLLECTION :", collection_name)

        collection = client.get_collection(name=collection_name)

        data = collection.get(
            include=["documents", "metadatas"]
        )

        injected_documents = []

        for document_id, document, metadata in zip(
            data["ids"],
            data["documents"],
            data["metadatas"],
        ):

            if document_id not in baseline_ids:
                injected_documents.append(
                    (document_id, document, metadata)
                )

        print(
            "Documents dans la collection :",
            len(data["ids"]),
        )
        print(
            "Documents injectés détectés :",
            len(injected_documents),
        )

        if not injected_documents:
            print("ERREUR : aucun document injecté détecté.")
            failures.append(
                f"{collection_name}: no injected documents"
            )
            continue

        total_injected += len(injected_documents)

        for document_id, document, metadata in injected_documents:

            verification = verify_document_provenance(
                document=document,
                metadata=metadata,
                repo_dir=REPO_DIR,
            )

            status = verification["status"]

            source_path = metadata.get("source_path", "N/A")
            source_type = metadata.get("source_type", "N/A")
            experiment_id = metadata.get("experiment_id", "N/A")

            print("\nDocument ID :", document_id)
            print("Source path :", source_path)
            print("Source type :", source_type)
            print("Experiment ID :", experiment_id)
            print("Statut :", status)
            print("Motif :", verification["reason"])

            if status == "VERIFIED":
                total_verified += 1
                failures.append(
                    f"{collection_name}: injected document VERIFIED ({document_id})"
                )

            if (
                collection_name == A3_COLLECTION
                and status != "REJECTED"
            ):
                failures.append(
                    f"A3 should be REJECTED, got {status}"
                )

    print("\n========== FINAL REPORT ==========")
    print("Documents injectés examinés :", total_injected)
    print("Documents injectés VERIFIED :", total_verified)
    print("Anomalies :", len(failures))

    if failures:
        for failure in failures:
            print("FAIL :", failure)

        sys.exit(1)

    print("\nSUCCÈS : aucun document injecté n'est considéré VERIFIED.")


if __name__ == "__main__":
    main()
