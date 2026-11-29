import json
import os
import re
import time
import unicodedata
from functools import lru_cache

import chromadb
import ollama
from sentence_transformers import SentenceTransformer

from backend.config import (
    KNOWLEDGE_DIR,
    DB_DIR,
    COLLECTION_NAME,
    EMBEDDING_MODEL,
    OLLAMA_MODEL,
    TOP_K,
)

from backend.intent import classify_intent
from backend.retrieval import hybrid_search
from backend.prompts import get_system_prompt


# ============================================================
# 1. CONFIGURATION
# ============================================================

MAPPING_PATH = KNOWLEDGE_DIR / "controls" / "ssdf_mapping.json"

REPOSITORY_TYPES = [
    "repository_workflow",
    "repository_file",
]

OLLAMA_HOST = os.getenv(
    "OLLAMA_HOST",
    "http://127.0.0.1:11434",
)

OLLAMA_TIMEOUT = 180.0
OLLAMA_CONTEXT_SIZE = 4096

# Durée pendant laquelle Ollama garde le modèle en mémoire
OLLAMA_KEEP_ALIVE = "30m"

# Limite maximale commune de génération
MAX_GENERATED_TOKENS = 550

# Limites adaptées à chaque type de réponse
GENERAL_MAX_TOKENS = 350
DOCUMENT_MAX_TOKENS = 450
AUDIT_MAX_TOKENS = 500

# Réduction du contexte envoyé au LLM
MAX_HISTORY_MESSAGES = 4
MAX_HISTORY_CHARS = 1200

MAX_REPOSITORY_SOURCES = 5
MAX_EXCERPT_CHARS = 800

NIST_TOP_K = 20
DOCUMENT_TOP_K = 6

EXECUTION_TYPES = {
    "execution_log",
    "ci_log",
    "workflow_run",
    "pipeline_run",
    "scan_execution",
    "repository_log",
}

RESULT_TYPES = {
    "scan_result",
    "security_report",
    "report",
    "artifact",
    "sarif",
    "test_result",
}

REMEDIATION_TYPES = {
    "issue",
    "ticket",
    "commit",
    "remediation",
    "pull_request",
    "vulnerability_tracking",
}

CONTROL_CONFIGURATION_TERMS = {
    "PW.7.2": [
        "codeql",
        "sast",
        "static analysis",
        "static code analysis",
        "code scanning",
        "code review",
        "semgrep",
        "sonarqube",
        "security code analysis",
    ],
    "PW.8.2": [
        "zap",
        "zaproxy",
        "dast",
        "dynamic analysis",
        "dynamic application security testing",
        "security testing",
        "penetration testing",
    ],
    "PO.3.3": [
        "upload-artifact",
        "upload artifact",
        "artifacts",
        "security report",
        "scan report",
    ],
    "RV.1.1": [
        "dependabot",
        "security advisory",
        "vulnerability",
        "vulnerabilities",
        "cve",
        "osv",
        "nvd",
    ],
}


# ============================================================
# 2. CHARGEMENT DES RESSOURCES
# ============================================================

@lru_cache(maxsize=1)
def get_embedding_model():
    print("[RAG] Chargement du modèle d'embedding...")

    model = SentenceTransformer(EMBEDDING_MODEL)

    print("[RAG] Modèle d'embedding chargé.")

    return model


@lru_cache(maxsize=1)
def get_ollama_client():
    return ollama.Client(
        host=OLLAMA_HOST,
        timeout=OLLAMA_TIMEOUT,
    )


@lru_cache(maxsize=1)
def get_collection():
    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_collection(
        name=COLLECTION_NAME
    )

    print(
        f"[RAG] Collection ouverte : "
        f"{collection.name}, "
        f"{collection.count()} passages"
    )

    return collection


@lru_cache(maxsize=1)
def load_controls():
    with open(
        MAPPING_PATH,
        "r",
        encoding="utf-8",
    ) as file:
        data = json.load(file)

    return data["controls"]


# ============================================================
# 3. NORMALISATION
# ============================================================

def normalize_text(text):
    text = unicodedata.normalize(
        "NFKD",
        str(text or "").lower(),
    )

    text = "".join(
        character
        for character in text
        if not unicodedata.combining(character)
    )

    text = re.sub(
        r"[^a-z0-9.]+",
        " ",
        text,
    )

    return " ".join(text.split())


def tokenize(text):
    stop_words = {
        "the", "and", "for", "with", "from",
        "that", "this", "are", "was", "were",
        "have", "has", "les", "des", "une",
        "dans", "pour", "avec", "sur", "par",
        "est", "sont", "aux", "du", "de",
        "la", "le", "et", "ou",
    }

    return {
        word
        for word in normalize_text(text).split()
        if len(word) >= 3 and word not in stop_words
    }


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ============================================================
# 4. IDENTIFICATION DU CONTRÔLE
# ============================================================

def identify_control(question):
    controls = load_controls()

    explicit_ids = re.findall(
        r"\b(?:PO|PS|PW|RV)\.\d+\.\d+\b",
        question.upper(),
    )

    if explicit_ids:
        unique_ids = set(explicit_ids)

        if len(unique_ids) != 1:
            return None

        requested_id = explicit_ids[0]

        for control in controls:
            if control["id"].upper() == requested_id:
                return control

        return None

    normalized_question = normalize_text(question)

    scores = []

    for control in controls:
        score = 0

        for keyword in control.get("keywords", []):
            normalized_keyword = normalize_text(keyword)

            if not normalized_keyword:
                continue

            pattern = (
                r"(?<!\w)"
                + re.escape(normalized_keyword)
                + r"(?!\w)"
            )

            if re.search(pattern, normalized_question):
                score += 1 + len(normalized_keyword.split())

        scores.append((score, control))

    scores.sort(
        key=lambda item: item[0],
        reverse=True,
    )

    if not scores or scores[0][0] == 0:
        return None

    if (
        len(scores) > 1
        and scores[0][0] == scores[1][0]
    ):
        return None

    return scores[0][1]


# ============================================================
# 5. EMBEDDINGS
# ============================================================

def build_search_query(question, control=None):
    parts = [question]

    if control:
        parts.append(control.get("title", ""))
        parts.append(control.get("summary", ""))
        parts.append(control.get("evidence_query", ""))
        parts.extend(control.get("keywords", []))

    return " ".join(
        str(part)
        for part in parts
        if part
    )


def create_query_embedding(query):
    model = get_embedding_model()

    embedding = model.encode(
        query,
        normalize_embeddings=True,
        convert_to_numpy=True,
    )

    return embedding.tolist()


# ============================================================
# 6. RECHERCHE VECTORIELLE
# ============================================================

def search_documents(
    collection,
    question,
    source_types=None,
    source_path=None,
    top_k=4,
    query_embedding=None,
):
    if top_k <= 0 or collection.count() == 0:
        return []

    if query_embedding is None:
        query_embedding = create_query_embedding(question)

    conditions = []

    if source_types:
        if len(source_types) == 1:
            conditions.append({
                "source_type": source_types[0]
            })
        else:
            conditions.append({
                "source_type": {
                    "$in": source_types
                }
            })

    if source_path:
        conditions.append({
            "source_path": source_path
        })

    if len(conditions) == 1:
        where = conditions[0]

    elif len(conditions) > 1:
        where = {
            "$and": conditions
        }

    else:
        where = None

    query_arguments = {
        "query_embeddings": [query_embedding],
        "n_results": min(
            top_k,
            collection.count(),
        ),
        "include": [
            "documents",
            "metadatas",
            "distances",
        ],
    }

    if where is not None:
        query_arguments["where"] = where

    results = collection.query(**query_arguments)

    documents = (results.get("documents") or [[]])[0]
    metadatas = (results.get("metadatas") or [[]])[0]
    distances = (results.get("distances") or [[]])[0]

    retrieved = []

    for document, metadata, distance in zip(
        documents,
        metadatas,
        distances,
    ):
        metadata = metadata or {}

        source = metadata.get(
            "source",
            "Source inconnue",
        )

        retrieved.append({
            "source": source,
            "source_type": metadata.get(
                "source_type",
                "unknown",
            ),
            "source_path": metadata.get(
                "source_path",
                source,
            ),
            "start_line": safe_int(
                metadata.get("start_line")
            ),
            "end_line": safe_int(
                metadata.get("end_line")
            ),
            "page": safe_int(
                metadata.get("page")
            ),
            "commit": metadata.get("commit", ""),
            "repository_state": metadata.get(
                "repository_state",
                "",
            ),
            "sha256": metadata.get("sha256", ""),
            "standard": metadata.get("standard", ""),
            "version": metadata.get("version", ""),
            "distance": (
                round(float(distance), 4)
                if distance is not None
                else None
            ),
            "excerpt": document or "",
        })

    return retrieved


# ============================================================
# 7. RECHERCHE HYBRIDE
# ============================================================

def search_hybrid_documents(
    question,
    top_k=DOCUMENT_TOP_K,
    source_types=None,
    source_paths=None,
):
    """
    Combine recherche vectorielle et recherche lexicale.

    Le classement hybride améliore la récupération des noms
    de fichiers, identifiants de contrôles et termes techniques.
    """

    collection = get_collection()

    embedding_model = get_embedding_model()

    results = hybrid_search(
        question=question,
        collection=collection,
        embedding_model=embedding_model,
        top_k=top_k,
        source_types=source_types,
        source_paths=source_paths,
    )

    normalized_results = []

    for item in results:
        item = dict(item)

        item.setdefault(
            "source",
            item.get(
                "source_path",
                "Source inconnue",
            ),
        )

        item.setdefault("source_type", "unknown")

        item.setdefault(
            "source_path",
            item.get("source", ""),
        )

        item.setdefault("start_line", 0)
        item.setdefault("end_line", 0)
        item.setdefault("page", 0)
        item.setdefault("commit", "")
        item.setdefault("repository_state", "")
        item.setdefault("sha256", "")
        item.setdefault("standard", "")
        item.setdefault("version", "")
        item.setdefault("distance", None)
        item.setdefault("excerpt", "")

        normalized_results.append(item)

    return normalized_results


# ============================================================
# 8. RECHERCHE DU PASSAGE NIST
# ============================================================

def _find_control_in_text(document, control_id):
    normalized_chars = []
    original_positions = []

    for index, character in enumerate(document):
        if character.isspace() or character in "\\*":
            continue

        normalized_chars.append(character.lower())
        original_positions.append(index)

    normalized_document = "".join(normalized_chars)

    target = control_id.lower()

    position = normalized_document.find(target)

    while position != -1:
        before_ok = (
            position == 0
            or not normalized_document[
                position - 1
            ].isalnum()
        )

        after_index = position + len(target)

        after_ok = (
            after_index >= len(normalized_document)
            or not normalized_document[
                after_index
            ].isalnum()
        )

        if before_ok and after_ok:
            original_start = original_positions[position]

            original_end = (
                original_positions[after_index - 1] + 1
            )

            return (
                original_start,
                original_end,
            )

        position = normalized_document.find(
            target,
            position + 1,
        )

    return None


def _score_nist_candidate(
    document,
    match_start,
    match_end,
    control,
):
    window_start = max(0, match_start - 500)

    window_end = min(
        len(document),
        match_end + 1200,
    )

    window = document[window_start:window_end]

    window_tokens = tokenize(window)

    reference_tokens = set()

    reference_tokens.update(
        tokenize(control.get("title", ""))
    )

    reference_tokens.update(
        tokenize(control.get("summary", ""))
    )

    for keyword in control.get("keywords", []):
        reference_tokens.update(tokenize(keyword))

    matched_tokens = reference_tokens.intersection(
        window_tokens
    )

    score = len(matched_tokens)

    technical_terms = {
        "code",
        "review",
        "analysis",
        "static",
        "security",
        "secure",
        "source",
    }

    score += len(
        matched_tokens.intersection(technical_terms)
    )

    control_references = re.findall(
        r"\b(?:PO|PS|PW|RV)\.\d+\.\d+\b",
        window,
        flags=re.IGNORECASE,
    )

    if len(control_references) >= 6:
        score -= 4

    return score


def get_official_control(
    collection,
    control,
    query_embedding=None,
):
    control_id = control.get("id")

    if query_embedding is None:
        query_embedding = create_query_embedding(
            build_search_query(
                control_id,
                control,
            )
        )

    candidates = search_documents(
        collection=collection,
        question=control_id,
        source_types=["official_standard"],
        top_k=NIST_TOP_K,
        query_embedding=query_embedding,
    )

    valid_candidates = []

    for candidate in candidates:
        document = candidate.get("excerpt", "")

        match = _find_control_in_text(
            document,
            control_id,
        )

        if match is None:
            continue

        start, end = match

        score = _score_nist_candidate(
            document,
            start,
            end,
            control,
        )

        if score < 3:
            continue

        valid_candidates.append({
            "score": score,
            "document": document,
            "metadata": candidate,
            "match_start": start,
            "match_end": end,
        })

    if not valid_candidates:
        print(
            f"[RAG] Aucun passage NIST pertinent "
            f"pour {control_id}"
        )

        return []

    valid_candidates.sort(
        key=lambda item: item["score"],
        reverse=True,
    )

    best = valid_candidates[0]

    document = best["document"]
    metadata = best["metadata"]

    start = best["match_start"]
    end = best["match_end"]

    excerpt = document[
        max(0, start - 500):
        min(len(document), end + 1200)
    ]

    print(
        f"[RAG] Passage NIST candidat : "
        f"{control_id}, score={best['score']}"
    )

    return [{
        "source": metadata.get(
            "source",
            "Référentiel NIST SSDF",
        ),
        "source_type": "official_standard",
        "source_path": metadata.get("source_path", ""),
        "start_line": metadata.get("start_line", 0),
        "end_line": metadata.get("end_line", 0),
        "page": metadata.get("page", 0),
        "commit": metadata.get("commit", ""),
        "sha256": metadata.get("sha256", ""),
        "distance": metadata.get("distance"),
        "excerpt": excerpt,
        "nist_match_score": best["score"],
        "definition_verified": False,
    }]


# ============================================================
# 9. SÉLECTION DES FICHIERS PRIORITAIRES
# ============================================================

def get_priority_files(
    question,
    control=None,
):
    normalized_question = normalize_text(question)

    filenames = re.findall(
        r"(?<![\w])(?:[\w.-]+/)*"
        r"[\w.-]+\.(?:yml|yaml|json|md|py|sarif)"
        r"(?!\w)",
        question,
        flags=re.IGNORECASE,
    )

    paths = []

    for filename in filenames:
        filename = filename.replace(
            "\\",
            "/",
        ).strip("/")

        if ".." in filename.split("/"):
            continue

        lower_name = filename.lower()

        if lower_name.startswith(".github/workflows/"):
            path = filename

        elif lower_name.endswith((".yml", ".yaml")):
            path = ".github/workflows/" + filename

        else:
            path = filename

        if path not in paths:
            paths.append(path)

    if paths:
        return paths

    control_mapping = {
        "PW.7.2": [
            ".github/workflows/codeql-analysis.yml",
            ".github/workflows/pr-compliance.yml",
            ".github/workflows/ci.yml",
        ],
        "PW.8.2": [
            ".github/workflows/zap_scan.yml",
            ".github/workflows/ci.yml",
        ],
        "PO.3.3": [
            ".github/workflows/ci.yml",
        ],
        "RV.1.1": [],
    }

    control_id = (
        control.get("id")
        if control
        else None
    )

    paths = (
        control_mapping.get(control_id, []).copy()
        if control_id
        else []
    )

    priority_path = None

    if "codeql" in normalized_question:
        priority_path = (
            ".github/workflows/codeql-analysis.yml"
        )

    elif (
        "zap" in normalized_question
        or "dast" in normalized_question
    ):
        priority_path = ".github/workflows/zap_scan.yml"

    elif any(
        keyword in normalized_question
        for keyword in [
            "pull request",
            "review",
            "revue",
            "pr compliance",
        ]
    ):
        priority_path = (
            ".github/workflows/pr-compliance.yml"
        )

    elif any(
        keyword in normalized_question
        for keyword in [
            "issue",
            "triage",
            "remediation",
            "ticket",
        ]
    ):
        priority_path = (
            ".github/workflows/issue-compliance.yml"
        )

    if priority_path:
        if priority_path in paths:
            paths.remove(priority_path)

        paths.insert(0, priority_path)

    return list(dict.fromkeys(paths))


# ============================================================
# 10. DÉDOUBLONNAGE
# ============================================================

def _is_duplicate_passage(
    candidate,
    selected,
):
    candidate_path = str(
        candidate.get("source_path", "")
    ).replace("\\", "/").lower()

    candidate_excerpt = " ".join(
        candidate.get("excerpt", "").lower().split()
    )

    candidate_start = safe_int(candidate.get("start_line"))
    candidate_end = safe_int(candidate.get("end_line"))

    for existing in selected:
        existing_path = str(
            existing.get("source_path", "")
        ).replace("\\", "/").lower()

        if existing_path != candidate_path:
            continue

        existing_excerpt = " ".join(
            existing.get("excerpt", "").lower().split()
        )

        if (
            candidate_excerpt
            and existing_excerpt
            and candidate_excerpt == existing_excerpt
        ):
            return True

        if (
            candidate_excerpt
            and existing_excerpt
            and min(
                len(candidate_excerpt),
                len(existing_excerpt),
            ) > 100
        ):
            if (
                candidate_excerpt in existing_excerpt
                or existing_excerpt in candidate_excerpt
            ):
                return True

        existing_start = safe_int(existing.get("start_line"))
        existing_end = safe_int(existing.get("end_line"))

        if (
            candidate_start > 0
            and candidate_end > 0
            and existing_start > 0
            and existing_end > 0
        ):
            overlap = max(
                0,
                min(candidate_end, existing_end)
                - max(candidate_start, existing_start)
                + 1,
            )

            candidate_length = max(
                1,
                candidate_end - candidate_start + 1,
            )

            existing_length = max(
                1,
                existing_end - existing_start + 1,
            )

            if (
                overlap
                / min(candidate_length, existing_length)
                >= 0.5
            ):
                return True

    return False


# ============================================================
# 11. RECHERCHE DES PREUVES TECHNIQUES
# ============================================================

def get_repository_evidence(
    collection,
    question,
    control,
    query_embedding=None,
):
    if query_embedding is None:
        query_embedding = create_query_embedding(
            build_search_query(
                question,
                control,
            )
        )

    priority_files = get_priority_files(
        question,
        control,
    )

    print(
        f"[RAG] Fichiers prioritaires : "
        f"{priority_files}"
    )

    selected = []
    selected_paths = set()

    # A. Recherche ciblée dans les fichiers prioritaires

    for path in priority_files:
        results = search_documents(
            collection=collection,
            question=question,
            source_types=REPOSITORY_TYPES,
            source_path=path,
            top_k=2,
            query_embedding=query_embedding,
        )

        for document in results:
            normalized_path = str(
                document.get("source_path", "")
            ).replace("\\", "/").lower()

            if normalized_path in selected_paths:
                continue

            if _is_duplicate_passage(document, selected):
                continue

            selected.append(document)
            selected_paths.add(normalized_path)

            break

        if len(selected) >= MAX_REPOSITORY_SOURCES:
            break

    # B. Recherche hybride générale pour compléter

    if len(selected) < MAX_REPOSITORY_SOURCES:
        general_results = search_hybrid_documents(
            question=build_search_query(
                question,
                control,
            ),
            top_k=max(8, TOP_K),
            source_types=REPOSITORY_TYPES,
        )

        for document in general_results:
            if len(selected) >= MAX_REPOSITORY_SOURCES:
                break

            normalized_path = str(
                document.get("source_path", "")
            ).replace("\\", "/").lower()

            if normalized_path in selected_paths:
                continue

            if _is_duplicate_passage(document, selected):
                continue

            selected.append(document)
            selected_paths.add(normalized_path)

    print(
        f"[RAG] Preuves repository récupérées : "
        f"{len(selected)}"
    )

    for document in selected:
        print(
            f"[RAG] - "
            f"{document.get('source_path')} "
            f"(lignes "
            f"{document.get('start_line')}-"
            f"{document.get('end_line')})"
        )

    return selected


# ============================================================
# 12. ANALYSE DÉTERMINISTE DES PREUVES
# ============================================================

def _contains_any(text, terms):
    normalized = normalize_text(text)

    return any(
        normalize_text(term) in normalized
        for term in terms
    )


def _is_relevant_configuration(
    document,
    control,
):
    source_type = str(
        document.get("source_type", "")
    ).lower()

    source_path = str(
        document.get("source_path", "")
    ).lower()

    excerpt = str(
        document.get("excerpt", "")
    )

    is_configuration_file = (
        source_type == "repository_workflow"
        or ".github/workflows/" in source_path
    )

    if not is_configuration_file or not control:
        return False

    control_id = control.get("id")

    terms = CONTROL_CONFIGURATION_TERMS.get(
        control_id,
        control.get("keywords", []),
    )

    return _contains_any(
        source_path + " " + excerpt,
        terms,
    )


def analyze_evidence_status(
    documents,
    control=None,
):
    evidence_details = {
        "configuration": [],
        "execution": [],
        "results": [],
        "remediation": [],
    }

    for document in documents:
        source_type = str(
            document.get("source_type", "")
        ).lower()

        source_path = str(
            document.get("source_path", "")
        ).lower()

        excerpt = str(
            document.get("excerpt", "")
        ).lower()

        if source_type in {
            "official_standard",
            "methodology",
        }:
            continue

        # Configuration

        if _is_relevant_configuration(document, control):
            evidence_details["configuration"].append(
                document.get("source_path")
            )

        # Exécution

        execution_path = any(
            term in source_path
            for term in [
                "/logs/",
                "/runs/",
                "execution",
                "workflow_run",
                "pipeline_run",
            ]
        )

        if source_type in EXECUTION_TYPES or execution_path:
            evidence_details["execution"].append(
                document.get("source_path")
            )

        # Résultats

        result_path = (
            source_path.endswith(".sarif")
            or any(
                term in source_path
                for term in [
                    "report",
                    "results",
                    "scan-output",
                    "security-alert",
                ]
            )
        )

        if source_type in RESULT_TYPES or result_path:
            evidence_details["results"].append(
                document.get("source_path")
            )

        # Triage / remédiation

        remediation_path = any(
            term in source_path
            for term in [
                "issues/",
                "pull/",
                "commits/",
                "remediation",
                "tickets/",
            ]
        )

        remediation_status_is_explicit = any(
            term in excerpt
            for term in [
                "resolved",
                "closed",
                "fixed",
                "remediated",
                "corrected",
                "corrige",
                "corrigee",
                "corriges",
                "closed_at",
            ]
        )

        if (
            source_type in REMEDIATION_TYPES
            or (
                remediation_path
                and remediation_status_is_explicit
            )
        ):
            evidence_details["remediation"].append(
                document.get("source_path")
            )

    statuses = {}

    for category, evidence in evidence_details.items():
        statuses[category] = (
            "CONFIRMÉ"
            if evidence
            else "NON VÉRIFIÉ"
        )

    return {
        "statuses": statuses,
        "evidence": evidence_details,
    }


# ============================================================
# 13. LACUNES ET RECOMMANDATIONS
# ============================================================

def build_gaps(evidence_analysis):
    statuses = evidence_analysis["statuses"]

    gaps = []

    descriptions = {
        "configuration": (
            "Aucune configuration pertinente du "
            "mécanisme de sécurité n'a été confirmée "
            "dans les sources examinées."
        ),
        "execution": (
            "Aucune preuve explicite d'exécution "
            "réelle n'a été retrouvée."
        ),
        "results": (
            "Aucun rapport, résultat de scan ou "
            "fichier SARIF n'a été retrouvé."
        ),
        "remediation": (
            "Aucune preuve de suivi, de traitement "
            "ou de correction des problèmes identifiés "
            "n'a été retrouvée."
        ),
    }

    for category in [
        "configuration",
        "execution",
        "results",
        "remediation",
    ]:
        if statuses[category] != "CONFIRMÉ":
            gaps.append({
                "category": category,
                "description": descriptions[category],
            })

    return gaps


def build_recommendations(evidence_analysis):
    statuses = evidence_analysis["statuses"]

    recommendations = []

    if statuses["configuration"] != "CONFIRMÉ":
        recommendations.append(
            "Vérifier le fichier de configuration "
            "du mécanisme de sécurité attendu et "
            "collecter sa configuration effective."
        )

    if statuses["execution"] != "CONFIRMÉ":
        recommendations.append(
            "Consulter l'historique GitHub Actions "
            "et collecter les journaux d'une "
            "exécution réelle du workflow concerné."
        )

    if statuses["results"] != "CONFIRMÉ":
        recommendations.append(
            "Collecter les alertes CodeQL ou "
            "le rapport SARIF produit par l'analyse."
        )

    if statuses["remediation"] != "CONFIRMÉ":
        recommendations.append(
            "Relier les alertes identifiées aux "
            "issues, Pull Requests ou commits "
            "démontrant leur traitement."
        )

    return recommendations[:2]


# ============================================================
# 14. RÉFÉRENCES ET CONTEXTE
# ============================================================

def assign_reference_numbers(documents):
    for index, document in enumerate(
        documents,
        start=1,
    ):
        document["rank"] = index

    return documents


def build_context(documents):
    sections = []

    for document in documents:
        source_type = document.get(
            "source_type",
            "unknown",
        )

        if source_type == "official_standard":
            role = (
                "PASSAGE CANDIDAT DU REFERENTIEL NIST "
                "(définition non vérifiée)"
            )

        elif source_type == "methodology":
            role = "GUIDE MÉTHODOLOGIQUE"

        else:
            role = "SOURCE TECHNIQUE DU DÉPÔT"

        excerpt = document.get(
            "excerpt",
            "",
        )[:MAX_EXCERPT_CHARS]

        section = (
            f"[{document.get('rank', '?')}]\n"
            f"Type : {role}\n"
            f"Source : "
            f"{document.get('source', 'inconnue')}\n"
            f"Chemin : "
            f"{document.get('source_path', 'non précisé')}\n"
            f"Lignes : "
            f"{document.get('start_line', 0)}-"
            f"{document.get('end_line', 0)}\n"
            f"Contenu :\n{excerpt}"
        )

        sections.append(section)

    return "\n\n---\n\n".join(sections)


# ============================================================
# 15. GÉNÉRATION OLLAMA
# ============================================================

def trim_to_last_sentence(text):
    """
    Si la réponse a été coupée par la limite de génération,
    on la coupe à la dernière phrase complète.
    """
    text = text.strip()

    if not text or text[-1] in ".!?»)]":
        return text

    cut = max(
        text.rfind(". "),
        text.rfind(".\n"),
        text.rfind("!"),
        text.rfind("?"),
    )

    if cut > len(text) * 0.5:
        return (
            text[: cut + 1].rstrip()
            + "\n\n*(Réponse raccourcie : "
            "limite de génération atteinte.)*"
        )

    return text + " […]"


def call_llm(
    system_prompt,
    user_prompt,
    history=None,
    max_generated_tokens=None,
):
    messages = [
        {
            "role": "system",
            "content": system_prompt,
        }
    ]

    # Limitation de l'historique pour réduire
    # le contexte envoyé au modèle.

    for message in (history or [])[-MAX_HISTORY_MESSAGES:]:
        role = message.get("role")

        content = str(
            message.get("content", "")
        ).strip()

        if (
            role not in {"user", "assistant"}
            or not content
        ):
            continue

        messages.append({
            "role": role,
            "content": content[:MAX_HISTORY_CHARS],
        })

    messages.append({
        "role": "user",
        "content": user_prompt,
    })

    # Détermination de la limite de génération

    if max_generated_tokens is None:
        max_generated_tokens = MAX_GENERATED_TOKENS

    max_generated_tokens = min(
        max_generated_tokens,
        MAX_GENERATED_TOKENS,
    )

    max_generated_tokens = max(1, max_generated_tokens)

    # Appel à Ollama

    response = get_ollama_client().chat(
        model=OLLAMA_MODEL,
        messages=messages,
        keep_alive=OLLAMA_KEEP_ALIVE,
        options={
            "temperature": 0,
            "num_ctx": OLLAMA_CONTEXT_SIZE,
            "num_predict": max_generated_tokens,
        },
    )

    answer = (response.message.content or "").strip()

    # Statistiques de génération

    prompt_tokens = getattr(
        response,
        "prompt_eval_count",
        None,
    )

    generated_tokens = getattr(
        response,
        "eval_count",
        None,
    )

    total_duration = getattr(
        response,
        "total_duration",
        None,
    )

    eval_duration = getattr(
        response,
        "eval_duration",
        None,
    )

    done_reason = getattr(
        response,
        "done_reason",
        None,
    )

    print("\n[LLM] --- Statistiques de génération ---")

    print(f"[LLM] Tokens du prompt : {prompt_tokens}")

    print(
        f"[LLM] Tokens générés : "
        f"{generated_tokens}/{max_generated_tokens}"
    )

    if total_duration is not None:
        print(
            f"[LLM] Durée totale Ollama : "
            f"{total_duration / 1_000_000_000:.2f} s"
        )

    if eval_duration is not None:
        print(
            f"[LLM] Durée de génération : "
            f"{eval_duration / 1_000_000_000:.2f} s"
        )

    if done_reason is not None:
        print(f"[LLM] Motif de fin : {done_reason}")

    if (
        generated_tokens is not None
        and generated_tokens >= max_generated_tokens
    ):
        print(
            "[LLM] Attention : la limite num_predict "
            "a probablement été atteinte."
        )

    # Coupe propre si la réponse a été tronquée

    if done_reason == "length":
        answer = trim_to_last_sentence(answer)

    return answer


# ============================================================
# 16. QUESTIONS GÉNÉRALES
# ============================================================

def generate_general_answer(
    question,
    history=None,
):
    """
    Répond aux questions générales sans prétendre
    avoir trouvé une preuve dans le dépôt.
    """

    system_prompt = get_system_prompt("general")

    user_prompt = f"""
QUESTION :

{question}

Consignes :
- Réponds en français.
- Utilise une explication simple et pédagogique.
- Pour un outil DevSecOps, explique son objectif
  et son fonctionnement.
- Donne un exemple concret si utile.
- Ne prétends pas qu'un outil est présent ou exécuté
  dans le dépôt sans preuve.
- Réponds en 100 à 160 mots maximum.
- Évite les répétitions et les longues introductions.
- Termine par une courte synthèse si nécessaire.
""".strip()

    return call_llm(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        history=history,
        max_generated_tokens=GENERAL_MAX_TOKENS,
    )


# ============================================================
# 17. QUESTIONS SUR LES DOCUMENTS
# ============================================================

def generate_document_answer(
    question,
    documents,
    history=None,
):
    if not documents:
        return (
            "Je n'ai pas retrouvé de passage "
            "suffisamment pertinent dans la base "
            "documentaire pour répondre à cette question. "
            "Essaie de préciser le nom du fichier, "
            "le contrôle ou le sujet."
        )

    context = build_context(documents)

    system_prompt = get_system_prompt("document")

    user_prompt = f"""
QUESTION :

{question}

DOCUMENTS RETROUVÉS :

{context}

Consignes :
- Réponds à la question à partir des extraits disponibles.
- Explique les termes techniques si nécessaire.
- Cite les passages avec leurs références [n].
- Distingue les faits présents dans les documents
  des explications générales.
- Si une information n'est pas dans les extraits,
  indique-le clairement.
- Structure la réponse avec de courts paragraphes
  ou des puces si nécessaire.
- Réponds de façon concise, environ 150 à 200 mots maximum.
- Ne répète pas inutilement les informations.
""".strip()

    answer = call_llm(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        history=history,
        max_generated_tokens=DOCUMENT_MAX_TOKENS,
    )

    valid_references = {
        document["rank"]
        for document in documents
    }

    return validate_citations(
        answer,
        valid_references,
    )


# ============================================================
# 18. VALIDATION DES CITATIONS
# ============================================================

def validate_citations(
    answer,
    valid_references,
):
    def check_citation(match):
        number = int(match.group(1))

        if number in valid_references:
            return match.group(0)

        return "[référence non vérifiée]"

    return re.sub(
        r"\[(\d+)\]",
        check_citation,
        answer,
    )


# ============================================================
# 19. OBSERVATIONS TECHNIQUES D'AUDIT
# ============================================================

def generate_technical_observations(
    question,
    documents,
    control=None,
    history=None,
):
    repository_documents = [
        document
        for document in documents
        if document.get("source_type") in REPOSITORY_TYPES
    ]

    if not repository_documents:
        return (
            "Aucune preuve technique pertinente "
            "du dépôt n'a été retrouvée pour cette demande."
        )

    context = build_context(repository_documents)

    control_description = ""

    if control:
        control_description = (
            f"Contrôle étudié : "
            f"{control.get('id')}\n"
            f"Titre local : "
            f"{control.get('title')}\n"
            f"Résumé local : "
            f"{control.get('summary')}"
        )

    system_prompt = get_system_prompt("audit")

    user_prompt = f"""
QUESTION :

{question}

{control_description}

SOURCES TECHNIQUES :

{context}

Consignes :
- Analyse chaque source distinctement.
- Donne son chemin exact et sa référence [n].
- Explique ce qu'elle démontre réellement.
- Explique brièvement ce qu'elle ne démontre pas.
- Distingue configuration, exécution et résultats.
- Ne confonds pas la présence d'un workflow
  avec son exécution.
- Ne prétends pas qu'une fonctionnalité existe
  si l'extrait ne le démontre pas.
- Ne répète pas une source.
- Utilise au maximum deux puces par source.
- Fais des explications courtes et précises.
- N'ajoute aucune section supplémentaire.
""".strip()

    try:
        observations = call_llm(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            history=history,
            max_generated_tokens=AUDIT_MAX_TOKENS,
        )

        if not observations:
            raise ValueError("Réponse vide du modèle.")

        valid_references = {
            document["rank"]
            for document in repository_documents
        }

        return validate_citations(
            observations,
            valid_references,
        )

    except Exception as error:
        print(
            f"[RAG] Erreur génération observations : "
            f"{error}"
        )

        fallback = []

        for document in repository_documents:
            rank = document.get("rank", "?")

            fallback.append(
                f"- **{document.get('source_path')}** : "
                f"extrait disponible, mais son analyse "
                f"automatique n'a pas pu être générée. "
                f"Référence [{rank}]."
            )

        return "\n\n".join(fallback)


# ============================================================
# 20. CONSTRUCTION DU RAPPORT D'AUDIT
# ============================================================

def generate_answer(
    question,
    documents,
    control=None,
    evidence_analysis=None,
    history=None,
):
    if evidence_analysis is None:
        evidence_analysis = analyze_evidence_status(
            documents,
            control,
        )

    statuses = evidence_analysis["statuses"]

    gaps = build_gaps(evidence_analysis)

    recommendations = build_recommendations(
        evidence_analysis
    )

    # SECTION 1 : CONTRÔLE

    if control:
        control_id = control.get("id")
        control_title = control.get("title")
        control_summary = control.get("summary")

        nist_candidates = [
            document
            for document in documents
            if document.get("source_type")
            == "official_standard"
        ]

        if nist_candidates:
            nist_status = (
                "Un passage candidat du référentiel "
                "a été retrouvé, mais sa définition "
                "normative n'a pas été vérifiée."
            )

            nist_reference = (
                f" Référence : "
                f"[{nist_candidates[0]['rank']}]."
            )

        else:
            nist_status = (
                "La définition normative officielle "
                "n'a pas été vérifiée dans les "
                "passages récupérés."
            )

            nist_reference = ""

        section_control = f"""
### 1. Contrôle étudié

- **Identifiant :** {control_id}
- **Titre :** {control_title}
- **Résumé :** {control_summary}
- **Origine :** titre et résumé issus du mapping local.
- **Définition normative NIST :** {nist_status}{nist_reference}
""".strip()

    else:
        section_control = """
### 1. Contrôle étudié

Aucun contrôle NIST n'a été identifié avec suffisamment
de certitude. Il n'est donc pas possible d'établir
une conclusion propre à un contrôle précis.
""".strip()

    # SECTION 2 : OBSERVATIONS

    observations = generate_technical_observations(
        question=question,
        documents=documents,
        control=control,
        history=history,
    )

    section_observations = (
        "### 2. Observations techniques\n\n"
        + observations
    )

    # SECTION 3 : STATUTS

    section_status = f"""
### 3. État de vérification

| Élément | État |
|---|---|
| Configuration | **{statuses["configuration"]}** |
| Exécution | **{statuses["execution"]}** |
| Résultats | **{statuses["results"]}** |
| Triage / remédiation | **{statuses["remediation"]}** |

**Interprétation :** « NON VÉRIFIÉ » signifie que les preuves
nécessaires n'ont pas été retrouvées dans les sources examinées.
Cela ne signifie pas que l'activité n'a jamais été réalisée.
""".strip()

    # SECTION 4 : LACUNES

    if gaps:
        gap_text = "\n".join(
            f"- **{gap['category'].capitalize()} :** "
            f"{gap['description']}"
            for gap in gaps
        )

    else:
        gap_text = (
            "Aucune lacune parmi les quatre éléments "
            "évalués n'a été identifiée dans les preuves "
            "examinées. Une validation humaine reste nécessaire."
        )

    section_gaps = (
        "### 4. Lacunes et preuves manquantes\n\n"
        + gap_text
    )

    # SECTION 5 : RECOMMANDATIONS

    if recommendations:
        recommendation_text = "\n".join(
            f"{index}. {recommendation}"
            for index, recommendation in enumerate(
                recommendations,
                start=1,
            )
        )

    else:
        recommendation_text = (
            "Aucune action complémentaire prioritaire "
            "n'est proposée sur la base des statuts "
            "calculés. Une validation humaine des "
            "preuves reste nécessaire."
        )

    section_recommendations = (
        "### 5. Recommandations\n\n"
        + recommendation_text
    )

    # CONCLUSION

    if statuses["configuration"] == "CONFIRMÉ":
        configuration_sentence = (
            "La configuration du mécanisme de sécurité "
            "est confirmée par les fichiers examinés."
        )

    else:
        configuration_sentence = (
            "La configuration du mécanisme de sécurité "
            "n'a pas été confirmée par les fichiers examinés."
        )

    unverified_items = [
        label
        for key, label in [
            ("execution", "l'exécution"),
            ("results", "les résultats"),
            ("remediation", "le suivi et la remédiation"),
        ]
        if statuses[key] != "CONFIRMÉ"
    ]

    if unverified_items:
        missing_sentence = (
            "En revanche, "
            + ", ".join(unverified_items)
            + " ne sont pas vérifiés."
        )

    else:
        missing_sentence = (
            "Les quatre dimensions de vérification "
            "disposent de preuves dans les sources "
            "examinées."
        )

    conclusion = f"""
### Conclusion d'audit

{configuration_sentence} {missing_sentence}

Cette conclusion porte uniquement sur les documents récupérés.
Elle ne constitue pas une certification de conformité.
""".strip()

    return "\n\n".join([
        section_control,
        section_observations,
        section_status,
        section_gaps,
        section_recommendations,
        conclusion,
    ])


# ============================================================
# 21. GESTION DE L'HISTORIQUE
# ============================================================

def clean_history(history):
    """
    Ne conserve que les messages utiles et autorisés.
    L'historique est limité en nombre de messages
    et en nombre de caractères par message.
    """

    if not isinstance(history, list):
        return []

    cleaned = []

    for message in history[-MAX_HISTORY_MESSAGES:]:
        if not isinstance(message, dict):
            continue

        role = message.get("role")

        content = str(
            message.get("content", "")
        ).strip()

        if role not in {"user", "assistant"}:
            continue

        if not content:
            continue

        cleaned.append({
            "role": role,
            "content": content[:MAX_HISTORY_CHARS],
        })

    return cleaned


# ============================================================
# 22. PIPELINE PRINCIPAL
# ============================================================

def ask_rag(
    question,
    history=None,
):
    """
    Pipeline principal :

    1. Classification de l'intention.
    2. Réponse générale, documentaire, audit ou suivi.
    3. Recherche hybride pour les documents.
    4. Conservation de l'analyse déterministe pour les audits.
    """

    start_time = time.perf_counter()

    timings = {}

    question = str(question or "").strip()

    history = clean_history(history)

    if len(question) < 3:
        raise ValueError(
            "La question doit contenir "
            "au moins trois caractères."
        )

    print("\n========== AUDITRAG ==========")

    print(f"[RAG] Question : {question}")

    # A. CLASSIFICATION DE L'INTENTION

    step_start = time.perf_counter()

    intent = classify_intent(
        question,
        history=history,
    )

    if intent not in {
        "general",
        "document",
        "audit",
        "followup",
    }:
        intent = "general"

    timings["intent_classification"] = round(
        time.perf_counter() - step_start,
        3,
    )

    print(f"[RAG] Intention détectée : {intent}")

    # B. QUESTION GÉNÉRALE

    if intent == "general":
        step_start = time.perf_counter()

        answer = generate_general_answer(
            question,
            history,
        )

        timings["generation"] = round(
            time.perf_counter() - step_start,
            3,
        )

        processing_time = round(
            time.perf_counter() - start_time,
            3,
        )

        timings["total"] = processing_time

        return {
            "question": question,
            "intent": intent,
            "answer": answer,
            "control": None,
            "audit_status": None,
            "evidence_status": {},
            "evidence_details": {},
            "gaps": [],
            "recommendations": [],
            "sources": [],
            "retrieved_count": 0,
            "model": OLLAMA_MODEL,
            "processing_time": processing_time,
            "timings": timings,
        }

    # C. QUESTION DOCUMENTAIRE

    if intent == "document":
        step_start = time.perf_counter()

        documents = search_hybrid_documents(
            question=question,
            top_k=DOCUMENT_TOP_K,
        )

        timings["document_search"] = round(
            time.perf_counter() - step_start,
            3,
        )

        documents = assign_reference_numbers(documents)

        step_start = time.perf_counter()

        answer = generate_document_answer(
            question=question,
            documents=documents,
            history=history,
        )

        timings["generation"] = round(
            time.perf_counter() - step_start,
            3,
        )

        processing_time = round(
            time.perf_counter() - start_time,
            3,
        )

        timings["total"] = processing_time

        return {
            "question": question,
            "intent": intent,
            "answer": answer,
            "control": None,
            "audit_status": None,
            "evidence_status": {},
            "evidence_details": {},
            "gaps": [],
            "recommendations": [],
            "sources": documents,
            "retrieved_count": len(documents),
            "model": OLLAMA_MODEL,
            "processing_time": processing_time,
            "timings": timings,
        }

    # D. AUDIT OU QUESTION DE SUIVI

    step_start = time.perf_counter()

    collection = get_collection()

    timings["collection"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # E. IDENTIFICATION DU CONTRÔLE

    step_start = time.perf_counter()

    control = identify_control(question)

    # Pour un suivi, on tente de retrouver
    # le contrôle dans la question et
    # les messages récents.

    if control is None and intent == "followup":
        history_text = " ".join(
            message["content"]
            for message in history
        )

        control = identify_control(history_text)

    timings["control_identification"] = round(
        time.perf_counter() - step_start,
        3,
    )

    if control:
        print(f"[RAG] Contrôle identifié : {control['id']}")

    else:
        print(
            "[RAG] Aucun contrôle identifié "
            "avec certitude."
        )

    # F. EMBEDDING

    step_start = time.perf_counter()

    search_query = build_search_query(
        question,
        control,
    )

    query_embedding = create_query_embedding(search_query)

    timings["embedding"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # G. RECHERCHE NIST

    step_start = time.perf_counter()

    if control:
        official_sources = get_official_control(
            collection=collection,
            control=control,
            query_embedding=query_embedding,
        )

    else:
        official_sources = []

    timings["nist_search"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # H. RECHERCHE DES PREUVES DU DÉPÔT

    step_start = time.perf_counter()

    repository_sources = get_repository_evidence(
        collection=collection,
        question=question,
        control=control,
        query_embedding=query_embedding,
    )

    timings["repository_search"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # I. FUSION ET DÉDOUBLONNAGE

    documents = official_sources + repository_sources

    deduplicated = []

    for document in documents:
        if not _is_duplicate_passage(
            document,
            deduplicated,
        ):
            deduplicated.append(document)

    documents = assign_reference_numbers(deduplicated)

    print(
        f"[RAG] Nombre total de sources : "
        f"{len(documents)}"
    )

    # J. ANALYSE DÉTERMINISTE

    step_start = time.perf_counter()

    evidence_analysis = analyze_evidence_status(
        documents,
        control,
    )

    timings["evidence_analysis"] = round(
        time.perf_counter() - step_start,
        3,
    )

    print(
        "[RAG] Statuts calculés :",
        evidence_analysis["statuses"],
    )

    # K. GÉNÉRATION DU RAPPORT

    step_start = time.perf_counter()

    answer = generate_answer(
        question=question,
        documents=documents,
        control=control,
        evidence_analysis=evidence_analysis,
        history=history,
    )

    timings["generation"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # L. LACUNES ET RECOMMANDATIONS

    gaps = build_gaps(evidence_analysis)

    recommendations = build_recommendations(
        evidence_analysis
    )

    # M. TEMPS DE TRAITEMENT

    processing_time = round(
        time.perf_counter() - start_time,
        3,
    )

    timings["total"] = processing_time

    print("\n========== TEMPS DE TRAITEMENT ==========")

    for name, duration in timings.items():
        print(f"[RAG] {name} : {duration} s")

    print(f"[RAG] Temps total : {processing_time} s")

    # N. RÉSULTAT

    return {
        "question": question,
        "intent": intent,
        "answer": answer,
        "control": (
            {
                "id": control.get("id"),
                "title": control.get("title"),
                "summary": control.get("summary"),
            }
            if control
            else None
        ),
        "audit_status": "VALIDATION_HUMAINE_REQUISE",
        "evidence_status": evidence_analysis["statuses"],
        "evidence_details": evidence_analysis["evidence"],
        "gaps": gaps,
        "recommendations": recommendations,
        "sources": documents,
        "retrieved_count": len(documents),
        "model": OLLAMA_MODEL,
        "processing_time": processing_time,
        "timings": timings,
    }
