"""Deterministic classification of user intents."""

from __future__ import annotations

import re
import unicodedata


def normalize_text(text: str) -> str:
    value = str(text or "").lower()
    value = unicodedata.normalize("NFKD", value)
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    return " ".join(value.split())


AUDIT_KEYWORDS = {
    "audit", "conformite", "controle", "preuve", "preuves",
    "evidence", "verification", "verifier", "non conforme",
    "lacune", "risque", "remediation", "remedier", "nist",
    "ssdf", "gap analysis", "evaluer la conformite",
    "evaluer le controle",
}

AUDIT_PATTERNS = (
    r"\becart\w*\b",
    r"\bexecut\w*\b",
    r"\bconfigur\w*\b",
)

DOCUMENT_KEYWORDS = {
    "explique le fichier", "expliquer le fichier",
    "explique ce fichier", "contenu du fichier",
    "analyse le fichier", "structure du fichier",
    "que contient", "a quoi sert le fichier",
    "role du fichier", "comment fonctionne le workflow",
    "explique le workflow", "decris le workflow",
    "resume le fichier", "resume le readme",
    "le workflow contient", "ce workflow contient",
    "dans le workflow", "dans ce workflow",
    "le workflow comporte", "les jobs du workflow",
    "quels sont les jobs", "liste les jobs",
    "job nomme", "job existe", "job appele",
    "job qui fait", "job qui execute", "job qui lance",
    "job qui run", "job qui build", "job qui test",
}

FOLLOWUP_PREFIXES = (
    "et ", "donc ", "alors ", "dans ce cas ",
    "pour ce fichier ", "pour ce workflow ",
    "ce fichier ", "ce workflow ", "cette configuration ",
    "ces resultats ", "peux-tu preciser", "peux tu preciser",
    "peux-tu developper", "peux tu developper",
    "donne un exemple", "un exemple", "continue",
    "quelles preuves manquent encore",
    "pourquoi cette execution", "pourquoi l execution",
    "pourquoi ce resultat",
    "que signifie non verifie",
    "que dois-je collecter", "que dois je collecter",
    "comment confirmer cette execution",
)

FILE_PATTERN = re.compile(
    r"(?<![\w.-])(?:[\w.-]+[/\\])*[\w.-]+\.(?:"
    r"yml|yaml|json|md|pdf|py|toml|txt|tsx|ts|js|jsx|xml|sh|"
    r"dockerfile|properties|cfg|ini|html|css|scss|sql)\b",
    re.IGNORECASE,
)

README_PATTERN = re.compile(
    r"(?<!\w)readme(?:\.md)?(?![\w.-])",
    re.IGNORECASE,
)

CONTROL_PATTERN = re.compile(
    r"\b(?:PW|PO|PS|RV)\.\d+(?:\.\d+)+\b",
    re.IGNORECASE,
)


def contains_keyword(text: str, keywords: set[str]) -> bool:
    normalized = normalize_text(text)

    for keyword in keywords:
        needle = normalize_text(keyword)

        if not needle:
            continue

        if " " in needle:
            if needle in normalized:
                return True
        elif re.search(rf"(?<!\w){re.escape(needle)}(?!\w)", normalized):
            return True

    return False


def contains_audit_pattern(text: str) -> bool:
    normalized = normalize_text(text)
    return any(re.search(pattern, normalized) for pattern in AUDIT_PATTERNS)


def is_followup_question(question: str, history=None) -> bool:
    if not history:
        return False

    normalized = normalize_text(question)
    return normalized.startswith(FOLLOWUP_PREFIXES)


def classify_intent(question: str, history=None) -> str:
    """Return audit, document, followup or general."""

    question = str(question or "").strip()

    if not question:
        return "general"

    normalized = normalize_text(question)

    if is_followup_question(question, history):
        return "followup"

    if CONTROL_PATTERN.search(question):
        return "audit"

    if contains_keyword(normalized, AUDIT_KEYWORDS):
        return "audit"

    if contains_audit_pattern(normalized):
        return "audit"

    if FILE_PATTERN.search(question) or README_PATTERN.search(question):
        return "document"

    if contains_keyword(normalized, DOCUMENT_KEYWORDS):
        return "document"

    return "general"
