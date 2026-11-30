"""Classification déterministe des intentions utilisateur."""

from __future__ import annotations

import re
import unicodedata


def normalize_text(text: str) -> str:
    value = str(text or "").lower()
    value = unicodedata.normalize("NFKD", value)
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    return " ".join(value.split())


AUDIT_KEYWORDS = {
    "audit", "conformite", "controle", "preuve", "preuves", "evidence",
    "verification", "verifier", "non conforme", "lacune", "risque",
    "remediation", "remedier", "nist", "ssdf", "gap analysis",
    "ecart", "evaluer la conformite", "evaluer le controle",
}

DOCUMENT_KEYWORDS = {
    "explique le fichier", "expliquer le fichier", "explique ce fichier",
    "contenu du fichier", "analyse le fichier", "structure du fichier",
    "que contient", "a quoi sert le fichier", "role du fichier",
    "comment fonctionne le workflow", "explique le workflow",
    "decris le workflow", "resume le fichier", "résume le fichier",
    # Questions sur les jobs et les workflows sans nom de fichier explicite
    "le workflow contient",
    "ce workflow contient",
    "dans le workflow",
    "dans ce workflow",
    "le workflow comporte",
    "les jobs du workflow",
    "quels sont les jobs",
    "liste les jobs",
    "job nommé",
    "job existe",
    "job appelé",
    "job qui fait",
    "job qui execute",
    "job qui lance",
    "job qui run",
    "job qui build",
    "job qui test",

}

REPOSITORY_KEYWORDS = {
    "dans ce depot", "dans le depot", "dans ce repository", "dans le repository",
    "dans ce projet", "de ce projet", "du projet", "du depot", "du repository",
    "code source", "arborescence", "architecture du projet", "architecture generale",
    "langages utilises dans", "technologies utilisees dans", "technologies du projet",
    "fichiers du projet", "notre application",
}

FOLLOWUP_PREFIXES = (
    "et ", "donc ", "alors ", "dans ce cas ", "pour ce fichier ",
    "pour ce workflow ", "ce fichier ", "ce workflow ", "cette configuration ",
    "ces resultats ", "peux-tu preciser", "peux tu preciser",
    "peux-tu developper", "peux tu developper", "donne un exemple",
    "un exemple", "continue", "pourquoi", "comment ca",
)

FILE_PATTERN = re.compile(
    r"(?<![\w.-])(?:[\w.-]+[/\\])*[\w.-]+\.(?:"
    r"yml|yaml|json|md|pdf|py|toml|txt|tsx|ts|js|jsx|xml|sh|"
    r"dockerfile|properties|cfg|ini|html|css|scss|sql)\b",
    re.IGNORECASE,
)

CONTROL_PATTERN = re.compile(r"\b(?:PW|PO|PS|RV)\.\d+(?:\.\d+)+\b", re.IGNORECASE)


def contains_keyword(text: str, keywords: set[str]) -> bool:
    normalized = normalize_text(text)
    for keyword in keywords:
        needle = normalize_text(keyword)
        if not needle:
            continue
        # Expressions à plusieurs mots : recherche de sous-chaîne ;
        # mots simples : limites de tokens pour éviter les faux positifs.
        if " " in needle:
            if needle in normalized:
                return True
        elif re.search(rf"(?<!\w){re.escape(needle)}(?!\w)", normalized):
            return True
    return False


def is_followup_question(question: str, history=None) -> bool:
    if not history:
        return False
    normalized = normalize_text(question)
    return normalized.startswith(FOLLOWUP_PREFIXES)


def classify_intent(question: str, history=None) -> str:
    """Retourne audit, document, followup ou general (jamais out_of_scope)."""
    question = str(question or "").strip()
    if not question:
        return "general"

    normalized = normalize_text(question)

    if CONTROL_PATTERN.search(question) or contains_keyword(normalized, AUDIT_KEYWORDS):
        return "audit"

    # La présence d'un chemin/fichier explicite est plus probante que
    # les mots génériques de la question.
    if FILE_PATTERN.search(question):
        return "document"

    if contains_keyword(normalized, DOCUMENT_KEYWORDS):
        return "document"

    if is_followup_question(question, history):
        return "followup"

    # Les questions de synthèse sur le dépôt restent dans le mode general :
    # le routeur RAG sait qu'elles doivent néanmoins chercher des preuves.
    if contains_keyword(normalized, REPOSITORY_KEYWORDS):
        return "general"

    # Les questions pédagogiques sans référence au dépôt sont générales.
    return "general"
