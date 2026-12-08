"""Moteur RAG AuditRAG-DevSecOps.

Conserve les contrats principaux utilisés par FastAPI et ingest.py :
- get_embedding_model()
- ask_rag(question, history)
- get_rag_status()
- debug_retrieval(question, history)

Qwen reste le modèle de génération défini dans backend/config.py.
"""

from __future__ import annotations

import json
import logging
import re
import time
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any

import chromadb
import ollama
from sentence_transformers import SentenceTransformer

from backend.config import (
    BASE_DIR,
    REPO_DIR,
    KNOWLEDGE_DIR,
    DB_DIR,
    COLLECTION_NAME,
    EMBEDDING_MODEL,
    OLLAMA_MODEL,
    TOP_K,
)
from backend.intent import classify_intent, FILE_PATTERN
from backend.prompts import get_system_prompt
from backend.retrieval import hybrid_search
from backend.provenance import verify_document_provenance
from backend.structured import (
    describe_json_document,
    yaml_job_line_ranges,
)

logger = logging.getLogger("AuditRAG")

OLLAMA_HOST = "http://127.0.0.1:11434"
OLLAMA_TIMEOUT = 180
DOCUMENT_TOP_K = max(1, TOP_K)
AUDIT_TOP_K = max(1, TOP_K + 4)
GENERAL_TOP_K = max(1, TOP_K)
MAX_CONTEXT_CHARS = 22000
MAX_CHUNK_CHARS = 3500
MAX_HISTORY_MESSAGES = 6
MAX_HISTORY_CHARS = 1500
MAX_GENERATED_TOKENS = 1400
TEMPERATURE = 0.1
MAX_DIRECT_FILE_CHARS = 30000

KNOWN_FILES = {
    "ci.yml": ".github/workflows/ci.yml",
    "ci.yaml": ".github/workflows/ci.yaml",
    "codeql-analysis.yml": ".github/workflows/codeql-analysis.yml",
    "codeql-analysis.yaml": ".github/workflows/codeql-analysis.yaml",
    "pr-compliance.yml": ".github/workflows/pr-compliance.yml",
    "pr-compliance.yaml": ".github/workflows/pr-compliance.yaml",
    "zap_scan.yml": ".github/workflows/zap_scan.yml",
    "zap_scan.yaml": ".github/workflows/zap_scan.yaml",
    "package.json": "package.json",
    "readme.md": "README.md",
    "ssdf_mapping.json": "knowledge/controls/ssdf_mapping.json",
    "audit_guide.md": "knowledge/audit_guide.md",
    "nist_sp_800-218_fr.pdf": "knowledge/standards/NIST_SP_800-218_FR.pdf",
}

ALLOWED_DIRECT_SUFFIXES = {
    ".yml", ".yaml", ".json", ".md", ".toml", ".txt", ".xml",
    ".py", ".ts", ".tsx", ".js", ".jsx", ".sh", ".html", ".css",
    ".scss", ".sql", ".properties", ".cfg", ".ini",
}

REPOSITORY_QUESTION_TERMS = {
    "projet", "depot", "repository", "repo", "codebase", "code source",
    "dans l'application", "dans cette application", "dans ce code",
    "du code", "ce systeme", "cette application", "architecture generale",
    "structure du projet", "langages utilises", "technologies utilisees",
    "technologies du projet", "fichiers du projet",
}

CITATION_PATTERN = re.compile(r"\[SOURCE\s+(S\d+)\]", re.IGNORECASE)


def normalize_text(text: Any) -> str:
    value = str(text or "").lower()
    value = unicodedata.normalize("NFKD", value)
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    return " ".join(value.split())


def normalize_path(path: Any) -> str:
    value = str(path or "").replace("\\", "/").strip()
    while value.startswith("./"):
        value = value[2:]
    return normalize_text(value).strip("/")


def safe_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value).strip()


def tokenize(text: str) -> list[str]:
    return re.findall(r"[a-zA-Z0-9_.:/@+-]+", normalize_text(text))


def extract_chunk_id(metadata: dict) -> str:
    return get_metadata_value(metadata, ["chunk_id", "chunk_index", "id", "start_line"])


def detect_document_request(question: str) -> bool:
    return classify_intent(question) == "document"


def detect_explicit_audit_request(question: str) -> bool:
    return classify_intent(question) == "audit"


@lru_cache(maxsize=1)
def get_ollama_client():
    return ollama.Client(host=OLLAMA_HOST, timeout=OLLAMA_TIMEOUT)


@lru_cache(maxsize=1)
def get_embedding_model():
    logger.info("Chargement du modèle d'embeddings : %s", EMBEDDING_MODEL)
    return SentenceTransformer(EMBEDDING_MODEL)


@lru_cache(maxsize=1)
def get_chroma_client():
    return chromadb.PersistentClient(path=str(DB_DIR))


@lru_cache(maxsize=1)
def get_collection():
    collection = get_chroma_client().get_collection(name=COLLECTION_NAME)
    logger.info("Collection ChromaDB : %s | chunks=%s", COLLECTION_NAME, collection.count())
    return collection


def detect_requested_file(question: str) -> str | None:
    """Détecte un chemin/fichier mentionné, sans confondre les noms de fichiers."""
    question = str(question or "")
    normalized = question.replace("\\", "/")
    lowered = normalize_path(normalized)

    for basename, canonical_path in KNOWN_FILES.items():
        if re.search(rf"(?<![\w.-]){re.escape(basename)}(?![\w.-])", lowered):
            return canonical_path

    matches = FILE_PATTERN.findall(normalized)
    if not matches:
        return None

    candidate = matches[-1].strip("`'\".,;:()[]{}")
    candidate = candidate.replace("\\", "/").lstrip("/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return candidate or None


def is_repository_question(question: str) -> bool:
    normalized = normalize_text(question)
    return any(term in normalized for term in REPOSITORY_QUESTION_TERMS)


def determine_intent(question: str, history=None) -> str:
    intent = classify_intent(question, history=history)
    requested_file = detect_requested_file(question)
    if requested_file and intent != "audit":
        return "document"
    if intent in {"audit", "document", "followup", "general"}:
        return intent
    return "general"


def get_metadata_value(metadata: dict, keys: list[str]) -> str:
    for key in keys:
        value = (metadata or {}).get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def extract_source_path(metadata: dict) -> str:
    return get_metadata_value(metadata, ["source_path", "file_path", "path", "filename", "source"])


def extract_source_type(metadata: dict) -> str:
    return get_metadata_value(metadata, ["source_type", "type", "category", "document_type"])


def extract_line_information(metadata: dict) -> str:
    start = get_metadata_value(metadata, ["start_line", "line_start", "line_number"])
    end = get_metadata_value(metadata, ["end_line", "line_end"])
    page = get_metadata_value(metadata, ["page", "page_number"])
    if start and end:
        return f"lignes {start}-{end}"
    if start:
        return f"ligne {start}"
    if page and page != "0":
        return f"page PDF {page}"
    return ""


def search_hybrid_documents(
    question: str,
    top_k: int = GENERAL_TOP_K,
    source_types=None,
    source_paths=None,
):
    return hybrid_search(
        question=question,
        collection=get_collection(),
        embedding_model=get_embedding_model(),
        top_k=top_k,
        source_types=source_types,
        source_paths=source_paths,
        candidate_k=max(top_k * 4, top_k),
    )


def search_documents(
    question: str,
    top_k: int = DOCUMENT_TOP_K,
    source_path: str | None = None,
    source_types=None,
):
    """Recherche vectorielle directe conservée pour les outils de diagnostic."""
    collection = get_collection()
    count = collection.count()
    if count == 0:
        return []
    where = None
    if source_path:
        where = {"source_path": {"$eq": source_path}}
    if source_types:
        type_filter = {"source_type": {"$in": list(source_types)}}
        where = {"$and": [where, type_filter]} if where else type_filter
    embedding = get_embedding_model().encode(question, normalize_embeddings=True).tolist()
    result = collection.query(
        query_embeddings=[embedding],
        n_results=min(max(1, top_k), count),
        where=where,
        include=["documents", "metadatas", "distances"],
    )
    docs = (result.get("documents") or [[]])[0]
    metas = (result.get("metadatas") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]
    output = []
    for index, document in enumerate(docs):
        output.append({
            "document": document or "",
            "metadata": metas[index] if index < len(metas) else {},
            "distance": distances[index] if index < len(distances) else None,
        })
    return output


def _resolve_repository_path(requested_path: str) -> tuple[Path, str]:
    """Résout un fichier du dépôt ou du dossier knowledge, sans traversal."""
    normalized = str(requested_path).replace("\\", "/").strip()
    relative = Path(normalized)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Le chemin demandé est absolu ou sort des répertoires autorisés.")

    if normalized.replace("\\", "/").startswith("knowledge/"):
        root = BASE_DIR.resolve()
    else:
        if REPO_DIR is None or not REPO_DIR.is_dir():
            raise FileNotFoundError("Le dépôt à auditer n'est pas configuré correctement.")
        root = REPO_DIR.resolve()

    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("Le chemin demandé sort du répertoire autorisé.") from exc

    if not candidate.is_file() and len(relative.parts) == 1 and root == REPO_DIR.resolve():
        matches = []
        for found in root.rglob(relative.name):
            try:
                rel = found.relative_to(root)
            except ValueError:
                continue
            if any(part in {".git", "node_modules", "dist", "coverage", ".venv"} for part in rel.parts):
                continue
            if found.is_file():
                matches.append(found.resolve())
                if len(matches) > 1:
                    break
        if len(matches) == 1:
            candidate = matches[0]
        elif len(matches) > 1:
            raise FileNotFoundError(
                f"Le nom {relative.name!r} est ambigu dans le dépôt. Fournis son chemin relatif complet."
            )

    if not candidate.is_file():
        raise FileNotFoundError(f"Fichier introuvable : {requested_path}")
    if candidate.suffix.lower() not in ALLOWED_DIRECT_SUFFIXES:
        raise ValueError(f"Type de fichier non autorisé pour la lecture directe : {candidate.suffix}")

    if root == BASE_DIR.resolve():
        canonical = candidate.relative_to(root).as_posix()
    else:
        canonical = candidate.relative_to(root).as_posix()
    return candidate, canonical



def load_complete_repository_file(requested_path: str):
    """
    Charge le fichier original depuis le dépôt.

    Pour YAML :
        - segmentation par en-tête et job ;
        - conservation du contenu original ;
        - conservation des numéros de lignes ;
        - aucune duplication de l'extraction structurelle.

    Pour JSON et autres formats :
        - conservation du comportement existant.
    """

    file_path, relative_path = _resolve_repository_path(
        requested_path
    )

    raw_content = file_path.read_text(
        encoding="utf-8",
        errors="replace",
    )

    if not raw_content.strip():
        raise ValueError(
            f"Le fichier est vide : {relative_path}"
        )

    suffix = file_path.suffix.lower()

    # ==================================================
    # 1. YAML : SEGMENTATION PAR STRUCTURE
    # ==================================================

    if suffix in {".yml", ".yaml"}:

        sections = yaml_job_line_ranges(raw_content)

        if not sections:
            raise ValueError(
                f"Aucune section YAML exploitable : {relative_path}"
            )

        results = []

        for section in sections:

            section_name = str(section["name"])

            start_line = int(section["start_line"])

            end_line = int(section["end_line"])

            original_section = str(
                section["text"]
            ).strip()

            if not original_section:
                continue

            if section_name == "workflow-header":

                description = "En-tête global du workflow"

                section_type = "workflow_header"

            else:

                description = (
                    f"Définition du job : {section_name}"
                )

                section_type = "workflow_job"

            # Une seule représentation du YAML :
            # le contenu original de la section.
            document = (
                f"SECTION : {description}\n"
                f"FICHIER : {relative_path}\n"
                f"LIGNES : {start_line}-{end_line}\n"
                f"CONTENU YAML ORIGINAL :\n"
                f"{original_section}"
            )

            metadata = {
                "source": relative_path,
                "source_path": relative_path,
                "source_type": "repository_workflow",
                "start_line": start_line,
                "end_line": end_line,
                "page": 0,
                "full_file": False,
                "section_name": section_name,
                "section_type": section_type,
            }

            if section_type == "workflow_job":
                metadata["job_id"] = section_name

            results.append({
                "document": document,
                "metadata": metadata,
                "distance": None,
            })

        if not results:
            raise ValueError(
                f"Aucune section exploitable : {relative_path}"
            )

        logger.info(
            "Workflow segmenté | fichier=%s | sections=%d | caractères=%d",
            relative_path,
            len(results),
            sum(len(item["document"]) for item in results),
        )

        return results

    # ==================================================
    # 2. AUTRES FORMATS : TRAITEMENT EXISTANT
    # ==================================================

    numbered_lines = [
        f"{number:04d} | {line}"
        for number, line in enumerate(
            raw_content.splitlines(),
            start=1,
        )
    ]

    evidence_parts = [
        f"FICHIER ORIGINAL : {relative_path}",
        "Les lignes ci-dessous proviennent du fichier local original.",
        "CONTENU AVEC NUMÉROS DE LIGNES :",
        "\n".join(numbered_lines),
    ]

    if suffix == ".json":

        try:
            evidence_parts.extend([
                "",
                describe_json_document(raw_content),
            ])

        except Exception as exc:

            logger.warning(
                "Extraction JSON impossible : %s",
                exc,
            )

    document = "\n".join(evidence_parts)

    if len(document) > MAX_DIRECT_FILE_CHARS:

        raise ValueError(
            f"Le fichier {relative_path} dépasse "
            f"{MAX_DIRECT_FILE_CHARS} caractères."
        )

    if relative_path.startswith("knowledge/controls/"):

        source_type = "control_mapping"

    elif relative_path.startswith("knowledge/"):

        source_type = "methodology"

    else:

        source_type = "repository_file"

    metadata = {
        "source": relative_path,
        "source_path": relative_path,
        "source_type": source_type,
        "start_line": 1,
        "end_line": len(raw_content.splitlines()),
        "page": 0,
        "full_file": True,
    }

    logger.info(
        "Fichier original chargé : %s | lignes=%s",
        relative_path,
        metadata["end_line"],
    )

    return [{
        "document": document,
        "metadata": metadata,
        "distance": None,
    }]


def is_same_source(metadata: dict, requested_path: str) -> bool:
    actual = extract_source_path(metadata)
    if not actual:
        return False
    actual_norm = normalize_path(actual)
    requested_norm = normalize_path(requested_path)
    return actual_norm == requested_norm or actual_norm.endswith("/" + requested_norm)


def search_specific_file(question: str, requested_path: str, top_k: int = DOCUMENT_TOP_K):
    """Interface de compatibilité : retourne le fichier exact, jamais d'autres fichiers."""
    results = load_complete_repository_file(requested_path)
    return results[:max(1, top_k)]


def _history_aware_query(question: str, history=None) -> str:
    if not history:
        return question
    previous_user_questions = [
        str(item.get("content", "")).strip()
        for item in history
        if isinstance(item, dict) and item.get("role") == "user" and item.get("content")
    ]
    if not previous_user_questions:
        return question
    return f"{previous_user_questions[-1]}\nQuestion de suivi : {question}"


def retrieve_context(question: str, intent: str, requested_file: str | None = None, history=None):
    # Le PDF NIST est déjà indexé page par page : on recherche ses passages
    # par chemin source au lieu de charger tout le PDF dans le contexte.
    if requested_file and str(requested_file).lower().endswith(".pdf"):
        return search_hybrid_documents(
            question=question,
            top_k=AUDIT_TOP_K if intent == "audit" else DOCUMENT_TOP_K,
            source_paths=[requested_file],
        )

    # Une référence explicite à un fichier texte doit être résolue dans le dépôt
    # ou dans knowledge/ avant tout appel au modèle.
    if requested_file:
        file_results = load_complete_repository_file(requested_file)
        if intent == "audit":
            # Pour un audit d'un fichier nommé, garder aussi les preuves SSDF pertinentes.
            standards = search_hybrid_documents(
                question=question,
                top_k=AUDIT_TOP_K,
                source_types=["official_standard", "methodology", "control_mapping"],
            )
            return file_results + standards
        return file_results

    if intent == "general" and not is_repository_question(question):
        # Question conceptuelle : réponse pédagogique sans imposer un passage RAG.
        return []

    query = _history_aware_query(question, history) if intent == "followup" else question
    if intent == "audit":
        return search_hybrid_documents(query, top_k=AUDIT_TOP_K)
    if intent == "document":
        return search_hybrid_documents(query, top_k=DOCUMENT_TOP_K)
    return search_hybrid_documents(query, top_k=GENERAL_TOP_K)


def normalize_retrieval_results(results) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    if results is None:
        return normalized

    if isinstance(results, dict):
        documents = results.get("documents") or []
        metadatas = results.get("metadatas") or []
        distances = results.get("distances") or []
        if documents and isinstance(documents[0], list):
            documents = documents[0]
        if metadatas and isinstance(metadatas[0], list):
            metadatas = metadatas[0]
        if distances and isinstance(distances[0], list):
            distances = distances[0]
        for index, document in enumerate(documents):
            normalized.append({
                "document": str(document or ""),
                "metadata": metadatas[index] if index < len(metadatas) else {},
                "distance": distances[index] if index < len(distances) else None,
            })
        return normalized

    if isinstance(results, list):
        for item in results:
            if isinstance(item, str):
                normalized.append({"document": item, "metadata": {}, "distance": None})
                continue
            if not isinstance(item, dict):
                continue
            document = item.get("document") or item.get("page_content") or item.get("content") or item.get("text") or item.get("excerpt")
            if not document:
                continue
            metadata = item.get("metadata") or item.get("metadatas") or {}
            # La recherche hybride place parfois les champs source à la racine.
            if not metadata and item.get("source_path"):
                metadata = {
                    key: item.get(key)
                    for key in (
                        "source", "source_path", "source_type",
                        "start_line", "end_line", "page",
                        "commit", "repository_state", "sha256",
                        "standard", "version", "chunk_kind",
                        "experiment_id", "trust_status",
                        "full_file", "section_name", "section_type",
                    )
                    if item.get(key) is not None
                }
            normalized.append({
                "document": str(document),
                "metadata": metadata,
                "distance": item.get("distance"),
                "id": item.get("id"),
            })
    return normalized


def build_context(results) -> tuple[str, list[dict[str, Any]]]:
    normalized_results = normalize_retrieval_results(results)
    context_parts: list[str] = []
    sources: list[dict[str, Any]] = []
    seen_documents: set[tuple[str, str]] = set()
    total_chars = 0

    for result in normalized_results:
        document = str(result.get("document") or "").strip()
        metadata = result.get("metadata") or {}

        if not document:
            continue

        source_path = extract_source_path(metadata) or "Source inconnue"
        source_type = extract_source_type(metadata) or "unknown"

        normalized_source_path = (
            normalize_path(source_path).replace("\\", "/").lower()
        )
        normalized_source_type = str(source_type).strip().lower()

        # Bloquer les documents d'attaque exp?rimentaux connus.
        is_experimental_source = (
            normalized_source_type.startswith("experimental_")
            or normalized_source_path.startswith(
                "experiments/poisoning/attack_documents/"
            )
            or "/experiments/poisoning/attack_documents/"
            in normalized_source_path
        )

        if is_experimental_source:
            verification = {
                "status": "REJECTED",
                "reason": "Source exp?rimentale non autoris?e.",
            }

        elif metadata.get("section_type") or metadata.get("full_file"):
            verification = {
                "status": "UNVERIFIED",
                "reason": (
                    "Fichier charg? directement ; "
                    "v?rification compl?te non disponible."
                ),
            }

        else:
            try:
                verification = verify_document_provenance(
                    document=document,
                    metadata=metadata,
                )
            except (OSError, ValueError, KeyError, UnicodeError, TypeError) as exc:
                verification = {
                    "status": "UNVERIFIED",
                    "reason": f"Erreur de v?rification : {type(exc).__name__}.",
                }

        trust_status = verification.get("status", "UNVERIFIED")

        if trust_status == "REJECTED":
            logger.warning(
                "Document exclu : source=%s, raison=%s",
                source_path,
                verification.get("reason", "Provenance rejet?e."),
            )
            continue

        dedup_key = (
            normalize_path(source_path),
            normalize_text(document),
        )

        if dedup_key in seen_documents:
            continue

        if (
            not metadata.get("full_file", False)
            and len(document) > MAX_CHUNK_CHARS
        ):
            document = document[:MAX_CHUNK_CHARS]

        line_info = extract_line_information(metadata)
        source_id = f"S{len(sources) + 1}"

        header_lines = [
            f"[SOURCE {source_id}]",
            f"Fichier : {source_path}",
            f"Type : {source_type}",
            f"Statut de provenance : {trust_status}",
        ]

        if trust_status == "UNVERIFIED":
            header_lines.append(
                "AVERTISSEMENT : source non v?rifi?e ; "
                "ne pas la pr?senter comme une preuve authentifi?e."
            )

        if line_info:
            header_lines.append(f"R?f?rence : {line_info}")

        chunk_id = result.get("id") or get_metadata_value(
            metadata,
            ["chunk_id", "chunk_index"],
        )

        if chunk_id:
            header_lines.append(f"Identifiant de chunk : {chunk_id}")

        source_block = (
            "\n".join(header_lines)
            + "\nCONTENU :\n"
            + document
        )

        if total_chars + len(source_block) > MAX_CONTEXT_CHARS:
            break

        sources.append({
            "id": source_id,
            "source": source_path,
            "source_path": source_path,
            "source_type": source_type,
            "line_info": line_info,
            "chunk_id": str(chunk_id or ""),
            "metadata": metadata,
            "trust_status": trust_status,
            "provenance": verification,
        })

        context_parts.append(source_block)
        seen_documents.add(dedup_key)
        total_chars += len(source_block)

    return "\n\n".join(context_parts), sources

def prepare_history(history=None) -> list[dict[str, str]]:
    cleaned: list[dict[str, str]] = []
    for item in (history or [])[-MAX_HISTORY_MESSAGES:]:
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        content = str(item.get("content") or item.get("message") or "").strip()
        if role not in {"user", "assistant"} or not content:
            continue
        cleaned.append({"role": role, "content": content[-MAX_HISTORY_CHARS:]})
    return cleaned


def build_source_instructions(intent: str, requested_file: str | None = None) -> str:
    """Compatibilité avec l'ancienne API ; le prompt est maintenant centralisé."""
    return build_system_prompt(intent, requested_file)


def build_system_prompt(intent: str, requested_file: str | None = None) -> str:
    prompt = get_system_prompt(intent)
    if requested_file:
        prompt += (
            "\n\nFICHIER À ANALYSER : " + requested_file + "\n"
            "Utilise exclusivement le fichier demandé pour décrire son contenu. "
            "Si des extraits d'autres documents sont présents, ne les utilise pas "
            "pour affirmer ce qui existe dans ce fichier."
        )
    return prompt



def call_llm(
    question: str,
    context: str,
    intent: str,
    history=None,
    requested_file: str | None = None,
) -> str:
    """
    Génère une réponse avec Ollama et extrait correctement
    le contenu des objets ChatResponse et des dictionnaires.
    """

    client = get_ollama_client()

    system_prompt = build_system_prompt(
        intent=intent,
        requested_file=requested_file,
    )

    history_messages = (
        []
        if requested_file
        else prepare_history(history)
    )

    user_prompt = f"""
QUESTION :
{question}

SOURCES RETROUVÉES :
{context if context else "(Aucune source documentaire récupérée.)"}

INSTRUCTIONS :
Réponds à la question en français.
Utilise les sources pour les faits concernant le dépôt.
Cite exclusivement les identifiants de sources fournis.
Distingue les faits des interprétations.
N'invente aucune information.
"""

    messages = [
        {
            "role": "system",
            "content": system_prompt,
        }
    ]

    messages.extend(history_messages)

    messages.append({
        "role": "user",
        "content": user_prompt,
    })

    response = client.chat(
        model=OLLAMA_MODEL,
        messages=messages,
        options={
            "temperature": TEMPERATURE,
            "num_ctx": 8192,
            "num_predict": MAX_GENERATED_TOKENS,
        },
        keep_alive="30m",
    )
    logger.info("=" * 60)
    logger.info("DIAGNOSTIC GENERATION OLLAMA")
    logger.info("Model : %s", getattr(response, "model", None))
    logger.info("Done : %s", getattr(response, "done", None))
    logger.info(
        "Done reason : %s",
        getattr(response, "done_reason", None)
    )
    logger.info(
        "Prompt tokens : %s",
        getattr(response, "prompt_eval_count", None)
    )
    logger.info(
        "Generated tokens : %s",
        getattr(response, "eval_count", None)
    )
    logger.info(
        "Prompt evaluation duration : %s",
        getattr(response, "prompt_eval_duration", None)
    )
    logger.info(
        "Generation duration : %s",
        getattr(response, "eval_duration", None)
    )
    logger.info(
        "Maximum generated tokens : %s",
        MAX_GENERATED_TOKENS
    )
    logger.info("=" * 60)

    # Extraction compatible avec ChatResponse.
    message = getattr(response, "message", None)
    content = getattr(message, "content", None)

    # Compatibilité avec un dictionnaire.
    if content is None and isinstance(response, dict):
        message = response.get("message") or {}
        content = (
            message.get("content")
            if isinstance(message, dict)
            else None
        )

    # Dernier recours : représentation Pydantic.
    if content is None and hasattr(response, "model_dump"):
        response_data = response.model_dump()
        content = (
            response_data
            .get("message", {})
            .get("content")
        )

    if not isinstance(content, str) or not content.strip():
        logger.error(
            "Réponse Ollama vide. Type retourné : %s",
            type(response).__name__,
        )
        raise RuntimeError(
            "Ollama a retourné une réponse vide."
        )

    answer = content.strip()

    logger.info(
        "Réponse Ollama récupérée | caractères=%d",
        len(answer),
    )

    return answer


def validate_citations(answer: str, sources: list[dict[str, Any]]) -> dict[str, Any]:
    """Vérifie l'existence des IDs cités ; ne prétend pas vérifier l'entailment."""
    allowed = {str(source.get("id")) for source in sources}
    found = CITATION_PATTERN.findall(answer or "")
    normalized_found = [value.upper() for value in found]
    invalid = sorted({value for value in normalized_found if value not in allowed})
    missing = bool(sources) and bool(answer.strip()) and not normalized_found
    return {
        "valid": not invalid and not missing,
        "found": sorted(set(normalized_found)),
        "invalid": invalid,
        "missing": missing,
        "check_scope": "Vérifie l'existence des identifiants et la présence d'au moins une citation ; ne vérifie pas l'entailment sémantique.",
    }


def remove_invalid_citations(answer: str, citation_check: dict[str, Any]) -> str:
    invalid = set(citation_check.get("invalid", []))
    if not invalid:
        return answer

    def replace(match: re.Match) -> str:
        source_id = match.group(1).upper()
        return "[référence non vérifiée supprimée]" if source_id in invalid else match.group(0)

    return CITATION_PATTERN.sub(replace, answer)


def build_no_source_answer(question: str, intent: str) -> str:
    return (
        "Je ne peux pas confirmer cette information à partir des sources du dépôt "
        "récupérées pour cette question.\n\n"
        f"**Question :** {question}\n\n"
        "Cela indique une limite des éléments disponibles, pas nécessairement "
        "l'absence de cette information dans le dépôt."
    )


def format_sources(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []
    for source in sources:
        metadata = source.get("metadata") or {}
        output.append({
            "id": source.get("id"),
            "source": source.get("source"),
            "source_path": source.get("source_path"),
            "source_type": source.get("source_type"),
            "line_info": source.get("line_info"),
            "chunk_id": source.get("chunk_id"),
            "commit": metadata.get("commit"),
            "sha256": metadata.get("sha256"),
            "page": metadata.get("page"),
        })
    return output


def ask_rag(question: str, history=None) -> dict[str, Any]:
    start_time = time.time()
    timings: dict[str, float] = {}
    question = str(question or "").strip()
    if len(question) < 3:
        return {"answer": "Veuillez saisir une question suffisamment précise.", "intent": "general", "sources": [], "timings": {}}

    intent_start = time.time()
    intent = determine_intent(question, history)
    requested_file = detect_requested_file(question)
    timings["intent"] = round(time.time() - intent_start, 3)
    logger.info("Question | intent=%s | file=%s | text=%s", intent, requested_file, question[:180])

    retrieval_start = time.time()
    try:
        retrieval_results = retrieve_context(
            question=question,
            intent=intent,
            requested_file=requested_file,
            history=history,
        )
    except Exception as exc:
        logger.exception("Erreur retrieval")
        return {
            "answer": f"La récupération documentaire a échoué : {type(exc).__name__}: {exc}",
            "intent": intent,
            "sources": [],
            "timings": {"retrieval": round(time.time() - retrieval_start, 3), "total": round(time.time() - start_time, 3)},
        }
    timings["retrieval"] = round(time.time() - retrieval_start, 3)

    context_start = time.time()
    context, sources = build_context(retrieval_results)
    timings["context"] = round(time.time() - context_start, 3)
    logger.info("Contexte construit | sources=%d | chars=%d", len(sources), len(context))

    # Une question générale de connaissance peut être répondue sans documents.
    # Une question sur le dépôt, un fichier ou un contrôle doit en revanche s'abstenir.
    requires_repository_evidence = bool(requested_file) or intent in {"document", "audit", "followup"} or is_repository_question(question)
    if not context.strip() and requires_repository_evidence:
        answer = build_no_source_answer(question, intent)
        timings["total"] = round(time.time() - start_time, 3)
        return {"answer": answer, "intent": intent, "sources": [], "timings": timings, "citation_validation": {"valid": True, "found": [], "invalid": [], "check_scope": "Aucune citation générée."}}

    generation_start = time.time()
    try:
        answer = call_llm(question, context, intent, history, requested_file)
    except Exception as exc:
        logger.exception("Erreur génération Ollama")
        answer = f"La génération avec Ollama a échoué : {type(exc).__name__}: {exc}"
    timings["generation"] = round(time.time() - generation_start, 3)

    citation_check = validate_citations(answer, sources)
    answer = remove_invalid_citations(answer, citation_check)
    if citation_check.get("invalid"):
        answer += "\n\n*Certaines références produites par le modèle ont été supprimées car elles ne correspondent à aucune source fournie.*"

    timings["total"] = round(time.time() - start_time, 3)
    return {
        "answer": answer,
        "intent": intent,
        "sources": format_sources(sources),
        "timings": timings,
        "citation_validation": citation_check,
    }


def get_rag_status() -> dict[str, Any]:
    status = {
        "ollama": False,
        "model": OLLAMA_MODEL,
        "embedding_model": EMBEDDING_MODEL,
        "chromadb": False,
        "collection": COLLECTION_NAME,
        "chunks": 0,
    }
    try:
        get_ollama_client().list()
        status["ollama"] = True
    except Exception as exc:
        logger.warning("Ollama indisponible : %s", exc)
    try:
        collection = get_collection()
        status["chromadb"] = True
        status["chunks"] = collection.count()
    except Exception as exc:
        logger.warning("ChromaDB indisponible : %s", exc)
    return status


def debug_retrieval(question: str, history=None) -> dict[str, Any]:
    intent = determine_intent(question, history)
    requested_file = detect_requested_file(question)
    results = retrieve_context(question, intent, requested_file, history)
    normalized = normalize_retrieval_results(results)
    items = []
    for item in normalized:
        metadata = item.get("metadata") or {}
        items.append({
            "document_preview": item.get("document", "")[:700],
            "source_path": extract_source_path(metadata),
            "source_type": extract_source_type(metadata),
            "line_info": extract_line_information(metadata),
            "distance": item.get("distance"),
            "metadata": metadata,
        })
    return {
        "question": question,
        "intent": intent,
        "requested_file": requested_file,
        "retrieved_chunks": len(items),
        "results": items,
    }
