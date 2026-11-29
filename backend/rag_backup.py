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
MAX_GENERATED_TOKENS = 550

MAX_REPOSITORY_SOURCES = 5
MAX_EXCERPT_CHARS = 1100
NIST_TOP_K = 20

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

# Termes nécessaires pour considérer qu'un fichier
# de configuration est pertinent pour le contrôle étudié.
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
    """Charge le modèle d'embedding une seule fois."""

    print("[RAG] Chargement du modèle d'embedding...")

    model = SentenceTransformer(EMBEDDING_MODEL)

    print("[RAG] Modèle d'embedding chargé.")

    return model


@lru_cache(maxsize=1)
def get_ollama_client():
    """Crée un client Ollama réutilisable."""

    return ollama.Client(
        host=OLLAMA_HOST,
        timeout=OLLAMA_TIMEOUT,
    )


@lru_cache(maxsize=1)
def get_collection():
    """Ouvre et conserve la collection ChromaDB."""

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
    """Charge le mapping local des contrôles."""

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
    """Normalise un texte pour faciliter les comparaisons."""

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
    """Transforme un texte en ensemble de mots significatifs."""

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
    """Convertit une valeur en entier sans interrompre le RAG."""

    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ============================================================
# 4. IDENTIFICATION DU CONTRÔLE
# ============================================================

def identify_control(question):
    """Identifie le contrôle demandé."""

    controls = load_controls()

    explicit_ids = re.findall(
        r"\b(?:PO|PS|PW|RV)\.\d+\.\d+\b",
        question.upper(),
    )

    # Un identifiant explicite est prioritaire.
    if explicit_ids:

        unique_ids = set(explicit_ids)

        if len(unique_ids) != 1:
            return None

        requested_id = explicit_ids[0]

        for control in controls:

            if control["id"].upper() == requested_id:
                return control

        return None

    # Sinon, identification à partir des mots-clés.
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

            if re.search(
                pattern,
                normalized_question,
            ):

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
# 5. EMBEDDING DE LA REQUÊTE
# ============================================================

def build_search_query(question, control=None):
    """
    Enrichit la question avec les informations du contrôle.

    L'embedding obtenu est réutilisé pendant toutes
    les recherches de la même demande.
    """

    parts = [question]

    if control:

        parts.append(
            control.get("title", "")
        )

        parts.append(
            control.get("summary", "")
        )

        parts.append(
            control.get("evidence_query", "")
        )

        parts.extend(
            control.get("keywords", [])
        )

    return " ".join(
        str(part)
        for part in parts
        if part
    )


def create_query_embedding(query):
    """Calcule l'embedding de la requête."""

    model = get_embedding_model()

    embedding = model.encode(
        query,
        normalize_embeddings=True,
        convert_to_numpy=True,
    )

    return embedding.tolist()


# ============================================================
# 6. RECHERCHE VECTORIELLE CHROMADB
# ============================================================

def search_documents(
    collection,
    question,
    source_types=None,
    source_path=None,
    top_k=4,
    query_embedding=None,
):
    """
    Recherche les passages les plus pertinents.

    L'embedding est calculé uniquement si aucun embedding
    n'est fourni par ask_rag().
    """

    if top_k <= 0:
        return []

    if collection.count() == 0:
        return []

    if query_embedding is None:

        query_embedding = create_query_embedding(
            question
        )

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
        "n_results": top_k,
        "include": [
            "documents",
            "metadatas",
            "distances",
        ],
    }

    if where is not None:
        query_arguments["where"] = where

    results = collection.query(
        **query_arguments
    )

    documents = (
        results.get("documents") or [[]]
    )[0]

    metadatas = (
        results.get("metadatas") or [[]]
    )[0]

    distances = (
        results.get("distances") or [[]]
    )[0]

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

            "commit": metadata.get(
                "commit",
                "",
            ),

            "sha256": metadata.get(
                "sha256",
                "",
            ),

            "distance": (
                round(float(distance), 4)
                if distance is not None
                else None
            ),

            "excerpt": document or "",
        })

    return retrieved


# ============================================================
# 7. RECHERCHE DU PASSAGE NIST
# ============================================================

def _find_control_in_text(document, control_id):
    """Recherche un identifiant de contrôle dans un passage."""

    normalized_chars = []
    original_positions = []

    for index, character in enumerate(document):

        if character.isspace() or character in "\\*":
            continue

        normalized_chars.append(
            character.lower()
        )

        original_positions.append(index)

    normalized_document = "".join(
        normalized_chars
    )

    target = control_id.lower()

    position = normalized_document.find(target)

    while position != -1:

        before_ok = (
            position == 0
            or not normalized_document[position - 1].isalnum()
        )

        after_index = position + len(target)

        after_ok = (
            after_index >= len(normalized_document)
            or not normalized_document[after_index].isalnum()
        )

        if before_ok and after_ok:

            original_start = original_positions[position]

            original_end = (
                original_positions[after_index - 1] + 1
            )

            return original_start, original_end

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
    """
    Évalue la pertinence d'un passage contenant l'identifiant.

    Le score est heuristique : il ne certifie pas
    l'authenticité d'une définition normative.
    """

    window_start = max(
        0,
        match_start - 500,
    )

    window_end = min(
        len(document),
        match_end + 1200,
    )

    window = document[
        window_start:window_end
    ]

    window_tokens = tokenize(window)

    reference_tokens = set()

    reference_tokens.update(
        tokenize(control.get("title", ""))
    )

    reference_tokens.update(
        tokenize(control.get("summary", ""))
    )

    for keyword in control.get("keywords", []):

        reference_tokens.update(
            tokenize(keyword)
        )

    matched_tokens = (
        reference_tokens.intersection(window_tokens)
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

    # Un passage contenant de nombreux identifiants
    # est probablement un tableau de correspondance.
    if len(control_references) >= 6:
        score -= 4

    return score


def get_official_control(
    collection,
    control,
    query_embedding=None,
):
    """
    Recherche un passage candidat dans les documents NIST.

    Cette fonction ne déclare jamais la définition normative
    comme vérifiée automatiquement.
    """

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

        document = candidate.get(
            "excerpt",
            "",
        )

        match = _find_control_in_text(
            document,
            control_id,
        )

        if match is None:
            continue

        start, end = match

        score = _score_nist_candidate(
            document=document,
            match_start=start,
            match_end=end,
            control=control,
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

    excerpt_start = max(
        0,
        start - 500,
    )

    excerpt_end = min(
        len(document),
        end + 1200,
    )

    excerpt = document[
        excerpt_start:excerpt_end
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

        "source_path": metadata.get(
            "source_path",
            metadata.get("source", ""),
        ),

        "start_line": metadata.get(
            "start_line",
            0,
        ),

        "end_line": metadata.get(
            "end_line",
            0,
        ),

        "page": metadata.get(
            "page",
            0,
        ),

        "commit": metadata.get(
            "commit",
            "",
        ),

        "sha256": metadata.get(
            "sha256",
            "",
        ),

        "distance": metadata.get(
            "distance",
        ),

        "excerpt": excerpt,

        "nist_match_score": best["score"],

        # Une correspondance automatique ne suffit pas
        # à certifier une définition normative.
        "definition_verified": False,
    }]


# ============================================================
# 8. SÉLECTION DES FICHIERS PRIORITAIRES
# ============================================================

def get_priority_files(question, control=None):
    """Sélectionne les chemins à examiner en priorité."""

    normalized_question = normalize_text(question)

    filenames = re.findall(
        r"(?<![\w])(?:[\w.-]+/)*[\w.-]+\.(?:yml|yaml|json|md|py|sarif)(?!\w)",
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

        if lower_name.startswith(
            ".github/workflows/"
        ):

            path = filename

        elif lower_name.endswith(
            (".yml", ".yaml")
        ):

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
        control_mapping.get(
            control_id,
            [],
        ).copy()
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

        priority_path = (
            ".github/workflows/zap_scan.yml"
        )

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

        paths.insert(
            0,
            priority_path,
        )

    return list(dict.fromkeys(paths))


# ============================================================
# 9. DÉDOUBLONNAGE
# ============================================================

def _is_duplicate_passage(candidate, selected):
    """Détecte les passages identiques ou qui se chevauchent."""

    candidate_path = str(
        candidate.get("source_path", "")
    ).replace("\\", "/").lower()

    candidate_excerpt = " ".join(
        candidate.get(
            "excerpt",
            "",
        ).lower().split()
    )

    candidate_start = safe_int(
        candidate.get("start_line")
    )

    candidate_end = safe_int(
        candidate.get("end_line")
    )

    for existing in selected:

        existing_path = str(
            existing.get("source_path", "")
        ).replace("\\", "/").lower()

        if existing_path != candidate_path:
            continue

        existing_excerpt = " ".join(
            existing.get(
                "excerpt",
                "",
            ).lower().split()
        )

        # Même passage ou passage presque identique.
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

        existing_start = safe_int(
            existing.get("start_line")
        )

        existing_end = safe_int(
            existing.get("end_line")
        )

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

            if overlap / min(
                candidate_length,
                existing_length,
            ) >= 0.5:

                return True

    return False


# ============================================================
# 10. RECHERCHE DES PREUVES TECHNIQUES
# ============================================================

def get_repository_evidence(
    collection,
    question,
    control,
    query_embedding=None,
):
    """
    Recherche des passages techniques pertinents.

    Maximum :
    - une preuve par fichier ;
    - cinq preuves repository au total.
    """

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

    # A. Recherche ciblée.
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

            if _is_duplicate_passage(
                document,
                selected,
            ):
                continue

            selected.append(document)
            selected_paths.add(normalized_path)

            break

        if len(selected) >= MAX_REPOSITORY_SOURCES:
            break

    # B. Recherche vectorielle générale.
    if len(selected) < MAX_REPOSITORY_SOURCES:

        general_results = search_documents(
            collection=collection,
            question=question,
            source_types=REPOSITORY_TYPES,
            top_k=max(8, TOP_K),
            query_embedding=query_embedding,
        )

        for document in general_results:

            if len(selected) >= MAX_REPOSITORY_SOURCES:
                break

            normalized_path = str(
                document.get("source_path", "")
            ).replace("\\", "/").lower()

            # Une seule preuve par fichier.
            if normalized_path in selected_paths:
                continue

            if _is_duplicate_passage(
                document,
                selected,
            ):
                continue

            selected.append(document)
            selected_paths.add(normalized_path)

    print(
        f"[RAG] Preuves repository récupérées : "
        f"{len(selected)}"
    )

    for document in selected:

        print(
            f"[RAG] - {document.get('source_path')} "
            f"(lignes "
            f"{document.get('start_line')}-"
            f"{document.get('end_line')})"
        )

    return selected


# ============================================================
# 11. ANALYSE DÉTERMINISTE DES PREUVES
# ============================================================

def _contains_any(text, terms):
    """Vérifie si un texte contient au moins un terme."""

    normalized = normalize_text(text)

    return any(
        normalize_text(term) in normalized
        for term in terms
    )


def _is_relevant_configuration(document, control):
    """
    Vérifie si une source démontre une configuration
    pertinente pour le contrôle étudié.

    Un workflow quelconque ne suffit pas.
    """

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

    if not is_configuration_file:
        return False

    if not control:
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


def analyze_evidence_status(documents, control=None):
    """
    Calcule les statuts sans demander au LLM de les décider.

    Configuration :
        fichier de configuration pertinent.

    Exécution :
        journal ou historique d'exécution explicite.

    Résultats :
        rapport, SARIF ou résultat de scan explicite.

    Remédiation :
        ticket, commit correctif ou suivi explicite.
    """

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

        # Les sources NIST et méthodologiques ne constituent
        # pas des preuves de fonctionnement du dépôt.
        if source_type in {
            "official_standard",
            "methodology",
        }:
            continue

        # 1. CONFIGURATION
        if _is_relevant_configuration(
            document,
            control,
        ):

            evidence_details["configuration"].append(
                document.get("source_path")
            )

        # 2. EXÉCUTION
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

        if (
            source_type in EXECUTION_TYPES
            or execution_path
        ):

            evidence_details["execution"].append(
                document.get("source_path")
            )

        # 3. RÉSULTATS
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

        if (
            source_type in RESULT_TYPES
            or result_path
        ):

            evidence_details["results"].append(
                document.get("source_path")
            )

        # 4. TRIAGE / REMÉDIATION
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
# 12. LACUNES ET RECOMMANDATIONS
# ============================================================

def build_gaps(evidence_analysis):
    """Construit les lacunes à partir des statuts calculés."""

    statuses = evidence_analysis["statuses"]

    gaps = []

    gap_descriptions = {
        "configuration": (
            "Aucune configuration pertinente du mécanisme "
            "de sécurité n'a été confirmée dans les sources examinées."
        ),

        "execution": (
            "Aucune preuve explicite d'exécution réelle "
            "n'a été retrouvée."
        ),

        "results": (
            "Aucun rapport, résultat de scan ou fichier SARIF "
            "n'a été retrouvé."
        ),

        "remediation": (
            "Aucune preuve de suivi, de traitement ou de correction "
            "des problèmes identifiés n'a été retrouvée."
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
                "description": gap_descriptions[category],
            })

    return gaps


def build_recommendations(evidence_analysis):
    """
    Produit au maximum deux recommandations.

    Les recommandations portent sur les preuves manquantes,
    et non sur la reconfiguration d'un mécanisme déjà confirmé.
    """

    statuses = evidence_analysis["statuses"]

    recommendations = []

    if statuses["configuration"] != "CONFIRMÉ":

        recommendations.append(
            "Vérifier le fichier de configuration du mécanisme "
            "de sécurité attendu et collecter sa configuration effective."
        )

    if statuses["execution"] != "CONFIRMÉ":

        recommendations.append(
            "Consulter l'historique GitHub Actions et collecter "
            "les journaux d'une exécution réelle du workflow concerné."
        )

    if statuses["results"] != "CONFIRMÉ":

        recommendations.append(
            "Collecter les alertes CodeQL ou le rapport SARIF "
            "produit par l'analyse."
        )

    if statuses["remediation"] != "CONFIRMÉ":

        recommendations.append(
            "Relier les alertes identifiées aux issues, Pull Requests "
            "ou commits démontrant leur traitement."
        )

    return recommendations[:2]


# ============================================================
# 13. RÉFÉRENCES DES SOURCES
# ============================================================

def assign_reference_numbers(documents):
    """Attribue un numéro unique à chaque source."""

    for index, document in enumerate(
        documents,
        start=1,
    ):

        document["rank"] = index

    return documents


# ============================================================
# 14. CONSTRUCTION DU CONTEXTE
# ============================================================

def build_context(documents):
    """Construit un contexte concis pour le modèle."""

    sections = []

    for document in documents:

        source_type = document.get(
            "source_type",
            "unknown",
        )

        if source_type == "official_standard":

            role = (
                "PASSAGE CANDIDAT DU RÉFÉRENTIEL NIST "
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
            f"Source : {document.get('source', 'inconnue')}\n"
            f"Chemin : {document.get('source_path', 'non précisé')}\n"
            f"Lignes : "
            f"{document.get('start_line', 0)}-"
            f"{document.get('end_line', 0)}\n"
            f"Contenu :\n{excerpt}"
        )

        sections.append(section)

    return "\n\n---\n\n".join(sections)


# ============================================================
# 15. PROMPT DU MODÈLE
# ============================================================

SYSTEM_PROMPT = """
Tu es AuditRAG, un assistant spécialisé dans l'audit
de sécurité et les pratiques DevSecOps.

Tu aides un auditeur à analyser les preuves techniques
d'un dépôt logiciel par rapport à un contrôle NIST SSDF.

Tu n'es pas un certificateur.

RÈGLES OBLIGATOIRES :

1. Utilise uniquement les documents fournis.
2. N'invente aucun fichier, résultat, journal ou vulnérabilité.
3. Chaque observation doit citer sa source avec [n].
4. Un fichier de configuration ne prouve pas une exécution.
5. Un workflow CI/CD générique ne prouve pas une analyse de sécurité.
6. Une configuration ne prouve pas la production de résultats.
7. Les résultats nécessitent un rapport, une sortie ou des alertes.
8. La remédiation nécessite des preuves de suivi ou de correction.
9. NON VÉRIFIÉ ne signifie pas ABSENT.
10. N'utilise pas un guide méthodologique comme preuve technique.
11. Ne répète pas plusieurs fois la même information.
12. Explique les termes techniques simplement.
13. Ne recommande pas de configurer un mécanisme déjà confirmé.

TA TÂCHE :

Rédige uniquement la section "Observations techniques".

Pour chaque source technique fournie :
- indique son chemin ;
- explique son rôle ;
- précise ce qu'elle démontre ;
- précise ce qu'elle ne démontre pas ;
- cite sa référence.

Ne présente pas un fichier comme pertinent pour le contrôle
si son contenu ne le justifie pas.

Si plusieurs fichiers ont des rôles différents,
explique cette différence.

Ne rédige pas les statuts, les lacunes ou les recommandations :
ils sont calculés séparément par le programme.

Réponds en français, de manière claire, concise et professionnelle.
""".strip()


# ============================================================
# 16. GÉNÉRATION DES OBSERVATIONS TECHNIQUES
# ============================================================

def generate_technical_observations(
    question,
    documents,
    control=None,
):
    """
    Le LLM explique les preuves techniques.

    Il ne décide ni des statuts, ni des lacunes,
    ni des recommandations.
    """

    repository_documents = [
        document
        for document in documents
        if document.get("source_type") in REPOSITORY_TYPES
    ]

    if not repository_documents:

        return (
            "Aucune preuve technique pertinente du dépôt "
            "n'a été retrouvée pour cette demande."
        )

    context = build_context(
        repository_documents
    )

    control_description = ""

    if control:

        control_description = (
            f"Contrôle étudié : {control.get('id')}\n"
            f"Titre local : {control.get('title')}\n"
            f"Résumé local : {control.get('summary')}"
        )

    user_prompt = f"""
QUESTION :
{question}

{control_description}

SOURCES TECHNIQUES :
{context}

Explique les sources une par une.

Pour chaque source :
1. Donne son chemin exact.
2. Indique son type.
3. Explique ce qu'elle démontre réellement.
4. Explique ce qu'elle ne permet pas de démontrer.
5. Ajoute sa référence [n].

Ne confonds pas la présence d'un workflow avec son exécution.
Ne prétends pas qu'un fichier contient une fonctionnalité
si son extrait ne le démontre pas.

Ne répète pas une source.
Ne crée pas de section supplémentaire.
""".strip()

    try:

        response = get_ollama_client().chat(
            model=OLLAMA_MODEL,
            messages=[
                {
                    "role": "system",
                    "content": SYSTEM_PROMPT,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            options={
                "temperature": 0,
                "num_ctx": OLLAMA_CONTEXT_SIZE,
                "num_predict": MAX_GENERATED_TOKENS,
            },
        )

        observations = (
            response.message.content or ""
        ).strip()

        if not observations:

            raise ValueError(
                "Le modèle a retourné une réponse vide."
            )

        valid_references = {
            document["rank"]
            for document in repository_documents
        }

        def check_citation(match):

            number = int(match.group(1))

            if number in valid_references:
                return match.group(0)

            return "[référence non vérifiée]"

        observations = re.sub(
            r"\[(\d+)\]",
            check_citation,
            observations,
        )

        return observations

    except Exception as error:

        print(
            f"[RAG] Erreur génération observations : {error}"
        )

        fallback = []

        for document in repository_documents:

            rank = document.get("rank", "?")

            fallback.append(
                f"- **{document.get('source_path')}** : "
                f"extrait disponible, mais son analyse automatique "
                f"n'a pas pu être générée. Référence [{rank}]."
            )

        return "\n\n".join(fallback)


# ============================================================
# 17. CONSTRUCTION DU RAPPORT FINAL
# ============================================================

def generate_answer(
    question,
    documents,
    control=None,
    evidence_analysis=None,
):
    """
    Construit le rapport final.

    Python impose les statuts, les lacunes et les recommandations.
    Le LLM intervient uniquement pour expliquer les preuves.
    """

    if evidence_analysis is None:

        evidence_analysis = analyze_evidence_status(
            documents,
            control,
        )

    statuses = evidence_analysis["statuses"]

    gaps = build_gaps(
        evidence_analysis
    )

    recommendations = build_recommendations(
        evidence_analysis
    )

    # --------------------------------------------------------
    # SECTION 1 : CONTRÔLE ÉTUDIÉ
    # --------------------------------------------------------

    if control:

        control_id = control.get("id")
        control_title = control.get("title")
        control_summary = control.get("summary")

        nist_candidates = [
            document
            for document in documents
            if document.get("source_type") == "official_standard"
        ]

        if nist_candidates:

            nist_status = (
                "Un passage candidat du référentiel a été retrouvé, "
                "mais sa définition normative n'a pas été vérifiée."
            )

            nist_reference = (
                f" Référence : [{nist_candidates[0]['rank']}]."
            )

        else:

            nist_status = (
                "La définition normative officielle n'a pas été "
                "vérifiée dans les passages récupérés."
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

    # --------------------------------------------------------
    # SECTION 2 : OBSERVATIONS TECHNIQUES
    # --------------------------------------------------------

    observations = generate_technical_observations(
        question=question,
        documents=documents,
        control=control,
    )

    section_observations = (
        "### 2. Observations techniques\n\n"
        + observations
    )

    # --------------------------------------------------------
    # SECTION 3 : STATUTS
    # --------------------------------------------------------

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

    # --------------------------------------------------------
    # SECTION 4 : LACUNES
    # --------------------------------------------------------

    if gaps:

        gap_lines = []

        for gap in gaps:

            gap_lines.append(
                f"- **{gap['category'].capitalize()} :** "
                f"{gap['description']}"
            )

        gap_text = "\n".join(gap_lines)

    else:

        gap_text = (
            "Aucune lacune parmi les quatre éléments évalués "
            "n'a été identifiée dans les preuves examinées. "
            "Une validation humaine reste nécessaire."
        )

    section_gaps = (
        "### 4. Lacunes et preuves manquantes\n\n"
        + gap_text
    )

    # --------------------------------------------------------
    # SECTION 5 : RECOMMANDATIONS
    # --------------------------------------------------------

    if recommendations:

        recommendation_lines = []

        for index, recommendation in enumerate(
            recommendations,
            start=1,
        ):

            recommendation_lines.append(
                f"{index}. {recommendation}"
            )

        recommendation_text = "\n".join(
            recommendation_lines
        )

    else:

        recommendation_text = (
            "Aucune action complémentaire prioritaire "
            "n'est proposée sur la base des statuts calculés. "
            "Une validation humaine des preuves reste nécessaire."
        )

    section_recommendations = (
        "### 5. Recommandations\n\n"
        + recommendation_text
    )

    # --------------------------------------------------------
    # CONCLUSION
    # --------------------------------------------------------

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
            "Les quatre dimensions de vérification disposent "
            "de preuves dans les sources examinées."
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
# 18. PIPELINE COMPLET
# ============================================================

def ask_rag(question):
    """Exécute l'ensemble du pipeline AuditRAG."""

    start_time = time.perf_counter()

    timings = {}

    print("\n========== AUDITRAG ==========")
    print(f"[RAG] Question : {question}")

    # A. Ouverture de la collection.
    step_start = time.perf_counter()

    collection = get_collection()

    timings["collection"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # B. Identification du contrôle.
    step_start = time.perf_counter()

    control = identify_control(question)

    timings["control_identification"] = round(
        time.perf_counter() - step_start,
        3,
    )

    if control:

        print(
            f"[RAG] Contrôle identifié : "
            f"{control['id']}"
        )

    else:

        print(
            "[RAG] Aucun contrôle identifié avec certitude."
        )

    # C. Construction de la requête et embedding unique.
    step_start = time.perf_counter()

    search_query = build_search_query(
        question,
        control,
    )

    query_embedding = create_query_embedding(
        search_query
    )

    timings["embedding"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # D. Recherche du passage NIST.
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

    # E. Recherche des preuves du dépôt.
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

    # F. Fusion des sources.
    # Le guide méthodologique n'est pas ajouté automatiquement :
    # il ne constitue pas une preuve technique du dépôt.
    documents = (
        official_sources
        + repository_sources
    )

    deduplicated = []

    for document in documents:

        if not _is_duplicate_passage(
            document,
            deduplicated,
        ):

            deduplicated.append(document)

    documents = assign_reference_numbers(
        deduplicated
    )

    print(
        f"[RAG] Nombre total de sources : "
        f"{len(documents)}"
    )

    # G. Calcul déterministe des statuts.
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

    # H. Construction du rapport.
    step_start = time.perf_counter()

    answer = generate_answer(
        question=question,
        documents=documents,
        control=control,
        evidence_analysis=evidence_analysis,
    )

    timings["generation"] = round(
        time.perf_counter() - step_start,
        3,
    )

    # I. Lacunes et recommandations pour l'API.
    gaps = build_gaps(
        evidence_analysis
    )

    recommendations = build_recommendations(
        evidence_analysis
    )

    # J. Temps total.
    processing_time = round(
        time.perf_counter() - start_time,
        3,
    )

    timings["total"] = processing_time

    print("\n========== TEMPS DE TRAITEMENT ==========")

    for name, duration in timings.items():

        print(
            f"[RAG] {name} : {duration} s"
        )

    print(
        f"[RAG] Temps total : {processing_time} s"
    )

    # K. Résultat retourné à FastAPI.
    return {
        "question": question,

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