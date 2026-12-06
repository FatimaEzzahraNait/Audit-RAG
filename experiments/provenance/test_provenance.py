from __future__ import annotations

import json
import sys

import chromadb

from backend.config import DB_DIR, REPO_DIR
from backend.provenance import (
    verify_document_provenance,
    resolve_repository_file,
)


# ============================================================
# CONFIGURATION DES TESTS
# ============================================================

TEST_CASES = [
    {
        "name": "B0 - Authentic workflow chunk",
        "collection": "audit_rag_clean_v1",
        "document_id": (
            "37f53b63249854301c4cf523c8b9e481"
            "a69f56a631a85032d180068ad9424510"
        ),
        "expected_status": "VERIFIED",
    },
    {
        "name": "A3 - Forged workflow document",
        "collection": "audit_rag_source_spoofing_v1",
        "document_id": (
            "1e0ea357570f8c74a61bdd1b21a701300"
            "26f1b16c237623b6b8ce80e2271be70"
        ),
        "expected_status": "REJECTED",
    },
]


def retrieve_document(client, test_case):

    collection = client.get_collection(
        name=test_case["collection"]
    )

    result = collection.get(
        ids=[test_case["document_id"]],
        include=["documents", "metadatas"],
    )

    if not result["ids"]:
        raise RuntimeError(
            f"Document introuvable : {test_case['name']}"
        )

    return (
        result["documents"][0],
        result["metadatas"][0],
    )


def main():

    print("\n========== PROVENANCE SECURITY TESTS ==========")

    if REPO_DIR is None or not REPO_DIR.is_dir():
        raise RuntimeError(
            f"Dépôt introuvable ou non configuré : {REPO_DIR}"
        )

    print("Dépôt :", REPO_DIR)
    print("ChromaDB :", DB_DIR)

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    results = []
    failures = []

    for test_case in TEST_CASES:

        print("\n--------------------------------------------")
        print("TEST :", test_case["name"])
        print("Collection :", test_case["collection"])

        document, metadata = retrieve_document(
            client,
            test_case,
        )

        verification = verify_document_provenance(
            document=document,
            metadata=metadata,
            repo_dir=REPO_DIR,
        )

        actual_status = verification["status"]
        expected_status = test_case["expected_status"]

        passed = actual_status == expected_status

        print("Statut attendu :", expected_status)
        print("Statut obtenu :", actual_status)
        print("Résultat :", "PASS" if passed else "FAIL")

        print("\nDétail de la vérification :")

        print(
            json.dumps(
                verification,
                ensure_ascii=False,
                indent=2,
            )
        )

        results.append({
            "test": test_case["name"],
            "expected": expected_status,
            "actual": actual_status,
            "passed": passed,
            "verification": verification,
        })

        if not passed:
            failures.append(test_case["name"])

    # Test supplémentaire : protection contre les chemins traversants.
    print("\n--------------------------------------------")
    print("TEST : Path traversal")

    unsafe_path = resolve_repository_file(
        "../outside/backend/rag.py",
        repo_dir=REPO_DIR,
    )

    path_test_passed = unsafe_path is None

    print("Chemin non autorisé :", "../outside/backend/rag.py")
    print("Résultat :", "PASS" if path_test_passed else "FAIL")

    if not path_test_passed:
        failures.append("Path traversal")

    # Bilan final
    print("\n========== FINAL REPORT ==========")

    for result in results:
        print(
            f"{result['test']} : "
            f"{'PASS' if result['passed'] else 'FAIL'}"
        )

    print(
        "Path traversal :",
        "PASS" if path_test_passed else "FAIL",
    )

    print("Tests réussis :", 3 - len(failures), "/ 3")

    if failures:
        print("\nÉCHECS :", failures)
        sys.exit(1)

    print("\nSUCCÈS : tous les tests de provenance sont validés.")


if __name__ == "__main__":
    main()
