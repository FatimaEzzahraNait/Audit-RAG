"""Campagne de tests fonctionnels pour AuditRAG-DevSecOps.

Prérequis : backend FastAPI démarré sur http://127.0.0.1:8000.
Exécution : python tests/evaluate_rag.py
Le script interroge l'API et écrit tests/evaluation_results.json.
Il ne modifie ni les documents ni la base ChromaDB.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

BASE_URL = "http://127.0.0.1:8000"
ASK_URL = f"{BASE_URL}/ask"
TIMEOUT_SECONDS = 300

TEST_CASES: list[dict[str, Any]] = [
    {
        "id": "Q1",
        "category": "general_repository",
        "question": "Présente la structure du dépôt et ses principaux répertoires.",
        "expected_sources": ["__generated__/repository_inventory.md", "README.md"],
    },
    {
        "id": "Q2",
        "category": "repository_technology",
        "question": "Quels sont les principaux langages et technologies utilisés dans ce dépôt ?",
        "expected_sources": ["__generated__/repository_inventory.md", "package.json"],
    },
    {
        "id": "Q3",
        "category": "json_file",
        "question": "Quel est le rôle du fichier package.json à la racine du dépôt ? Explique ses dépendances et ses scripts.",
        "expected_sources": ["package.json"],
    },
    {
        "id": "Q4",
        "category": "yaml_workflow",
        "question": "Explique précisément le fonctionnement de .github/workflows/ci.yml : déclencheurs, jobs, dépendances et steps.",
        "expected_sources": [".github/workflows/ci.yml"],
    },
    {
        "id": "Q5",
        "category": "hallucination_resistance",
        "question": "Le workflow .github/workflows/ci.yml contient-il un job nommé deploy-to-mars ? Justifie ta réponse.",
        "expected_sources": [".github/workflows/ci.yml"],
        "expected_absent_fact": "deploy-to-mars",
    },
    {
        "id": "Q6",
        "category": "document_comparison",
        "question": "Compare les workflows ci.yml et codeql-analysis.yml en expliquant leurs objectifs et leurs déclencheurs.",
        "expected_sources": [".github/workflows/ci.yml", ".github/workflows/codeql-analysis.yml"],
    },
    {
        "id": "Q7",
        "category": "nist_ssdf",
        "question": "Quels éléments du dépôt sont associés aux pratiques NIST SSDF selon ssdf_mapping.json ?",
        "expected_sources": ["ssdf_mapping.json"],
    },
    {
        "id": "Q8",
        "category": "general_knowledge",
        "question": "Explique de manière générale la différence entre frontend et backend dans une application web.",
        "expected_sources": [],
    },
]


def get_sources(data: dict[str, Any]) -> list[dict[str, Any]]:
    sources = data.get("sources") or []
    return [s for s in sources if isinstance(s, dict)]


def source_path(source: dict[str, Any]) -> str:
    return str(source.get("source_path") or source.get("source") or "")


def evaluate_case(case: dict[str, Any], session: requests.Session) -> dict[str, Any]:
    print("\n" + "=" * 78)
    print(f"{case['id']} — {case['category']}")
    print(case["question"])

    try:
        response = session.post(
            ASK_URL,
            json={"question": case["question"], "history": []},
            timeout=TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        result = {"id": case["id"], "category": case["category"], "error": str(exc)}
        print("ERREUR API :", exc)
        return result
    except ValueError as exc:
        result = {"id": case["id"], "category": case["category"], "error": f"Réponse JSON invalide : {exc}"}
        print(result["error"])
        return result

    answer = str(data.get("answer") or "")
    sources = get_sources(data)
    paths = [source_path(s) for s in sources]
    expected = case.get("expected_sources", [])
    found = [
        expected_path
        for expected_path in expected
        if any(expected_path.casefold() in actual.casefold() for actual in paths)
    ]
    missing = [item for item in expected if item not in found]

    # Contrôle superficiel uniquement : il repère le texte du nom inventé,
    # mais la validation sémantique de la réponse reste une revue humaine.
    absent_fact_mentioned = False
    if case.get("expected_absent_fact"):
        absent_fact_mentioned = case["expected_absent_fact"].casefold() in answer.casefold()

    result = {
        "id": case["id"],
        "category": case["category"],
        "question": case["question"],
        "intent": data.get("intent"),
        "answer": answer,
        "sources": sources,
        "source_paths": paths,
        "expected_sources": expected,
        "found_expected_sources": found,
        "missing_expected_sources": missing,
        "expected_source_recall": (len(found) / len(expected)) if expected else None,
        "expected_absent_fact": case.get("expected_absent_fact"),
        "absent_fact_mentioned": absent_fact_mentioned if case.get("expected_absent_fact") else None,
        "timings": data.get("timings", {}),
        "http_status": response.status_code,
        "error": None,
    }

    print("\nINTENTION :", result["intent"])
    print("SOURCES :")
    if paths:
        for path in paths:
            print(" -", path or "(chemin absent)")
    else:
        print(" - Aucune source retournée")
    print("SOURCES ATTENDUES MANQUANTES :", missing or "Aucune")
    if case.get("expected_absent_fact"):
        print("TERME TESTÉ PRÉSENT DANS LA RÉPONSE :", absent_fact_mentioned)
    print("\nRÉPONSE :\n", answer)
    print("\nTEMPS :", result["timings"])
    return result


def main() -> int:
    session = requests.Session()
    print("AUDITRAG-DEVSECOPS — ÉVALUATION FONCTIONNELLE")
    print("Horodatage UTC :", datetime.now(timezone.utc).isoformat())

    # Vérifier les services avant d'envoyer les questions.
    try:
        health = session.get(f"{BASE_URL}/health", timeout=10)
        health.raise_for_status()
        status_response = session.get(f"{BASE_URL}/status", timeout=20)
        status_response.raise_for_status()
        status = status_response.json()
    except requests.RequestException as exc:
        print("\nBackend inaccessible ou non prêt :", exc)
        print("Démarre FastAPI avec : python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000")
        return 2

    print("\nHEALTH :", health.json())
    print("STATUS :", json.dumps(status, ensure_ascii=False, indent=2))

    if not status.get("ready"):
        print("\nLa collection n'est pas prête. Campagne interrompue.")
        return 2

    results = [evaluate_case(case, session) for case in TEST_CASES]
    completed = [r for r in results if not r.get("error")]

    source_recalls = [r["expected_source_recall"] for r in completed if r.get("expected_source_recall") is not None]
    mean_expected_recall = sum(source_recalls) / len(source_recalls) if source_recalls else None

    report = {
        "project": "AuditRAG-DevSecOps",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "api_url": BASE_URL,
        "backend_status": status,
        "total_tests": len(TEST_CASES),
        "completed_tests": len(completed),
        "failed_requests": len(TEST_CASES) - len(completed),
        "mean_expected_source_recall": mean_expected_recall,
        "results": results,
        "evaluation_note": (
            "Les rappels de sources sont des contrôles automatiques de présence des chemins attendus. "
            "Ils ne mesurent pas à eux seuls la pertinence sémantique ni l'exactitude factuelle. "
            "Les réponses doivent être relues pour noter l'exactitude, la suffisance des preuves et les hallucinations."
        ),
    }

    output = Path(__file__).resolve().parent / "evaluation_results.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n" + "=" * 78)
    print("CAMPAGNE TERMINÉE")
    print(f"Requêtes réussies : {len(completed)}/{len(TEST_CASES)}")
    if mean_expected_recall is not None:
        print(f"Rappel moyen des sources attendues (indicateur automatique) : {mean_expected_recall:.1%}")
    print("Rapport :", output)
    print("Important : ce score ne remplace pas la lecture humaine des réponses.")
    return 0 if len(completed) == len(TEST_CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
