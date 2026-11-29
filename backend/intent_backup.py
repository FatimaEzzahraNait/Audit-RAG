import re
import unicodedata


# ============================================================
# 1. NORMALISATION DU TEXTE
# ============================================================

# Apostrophes typographiques (collées depuis Word, mobile, etc.)
APOSTROPHES = str.maketrans({
    "\u2019": "'",
    "\u2018": "'",
    "\u02bc": "'",
    "\u00b4": "'",
    "`": "'",
})


def normalize_text(text: str) -> str:
    """
    Normaliser une question :
    - apostrophes typographiques remplacées par '
    - minuscules
    - suppression des accents
    - suppression des espaces inutiles
    """

    text = str(text or "").translate(APOSTROPHES)

    text = unicodedata.normalize("NFKD", text)

    text = "".join(
        char
        for char in text
        if not unicodedata.combining(char)
    )

    return " ".join(text.lower().strip().split())


# ============================================================
# 2. MOTS-CLÉS PAR INTENTION
# ============================================================

# Demandes explicites de définition ou d'explication générale.
# Remarque : « pourquoi » n'est volontairement plus dans cette
# liste. Seul, il ne suffit pas à dire qu'une question est
# générale : « Pourquoi l'exécution est-elle NON VÉRIFIÉE ? »
# est une question de suivi.
GENERAL_KEYWORDS = [
    "c'est quoi",
    "c est quoi",
    "qu'est-ce que",
    "qu'est ce que",
    "qu est-ce que",
    "qu est ce que",
    "definition",
    "definir",
    "a quoi sert",
    "comment fonctionne",
    "comment marche",
    "difference entre",
    "explique moi ce qu'est",
    "explique moi ce que signifie",
]

DOCUMENT_KEYWORDS = [
    "resume",
    "resumer",
    "explique le fichier",
    "explique le workflow",
    "explique le document",
    "explique le contenu",
    "contenu du fichier",
    "contenu du workflow",
    "que contient",
    "que fait le workflow",
    "dans le fichier",
    "dans le document",
    "dans le workflow",
    "compare les documents",
    "extraire",
    "recherche dans les documents",
    "cherche dans les fichiers",
]

AUDIT_KEYWORDS = [
    "est-il conforme",
    "est elle conforme",
    "est-ce conforme",
    "le depot respecte",
    "le projet respecte",
    "respecte-t-il",
    "respecte t il",
    "est conforme",
    "evaluer la conformite",
    "evaluation de conformite",
    "evalue la conformite",
    "analyser la conformite",
    "analyse de conformite",
    "realiser un audit",
    "realise un audit",
    "effectuer un audit",
    "lancer un audit",
    "faire un audit",
    "audit du depot",
    "audit de securite",
    "identifier les ecarts",
    "identifie les ecarts",
    "identifie les lacunes",
    "quelles preuves manquent",
    "preuves de conformite",
    "quels sont les risques",
    "quels ecarts",
    "quelles sont les lacunes",
    "controler la conformite",
    # Questions sur l'exécution ou la configuration réelle
    "ete execute",
    "ete executee",
    "correctement configure",
    "bien configure",
]

FOLLOWUP_KEYWORDS = [
    "et ensuite",
    "et pourquoi",
    "et comment",
    "et quels",
    "et quelle",
    "plus de details",
    "explique davantage",
    "pourquoi cela",
    "que signifie cela",
    "qu'en est-il",
    "celui-ci",
    "celle-ci",
    "ce resultat",
    "ces resultats",
    "ce fichier",
    "cette preuve",
    "quelles preuves manquent encore",
    "peux-tu preciser",
    "peux tu preciser",
    "developpe ce point",
]

# Termes liés aux résultats d'un audit. Avec un historique de
# conversation, ils indiquent presque toujours une question
# de suivi sur l'audit précédent.
FOLLOWUP_CONTEXT_TERMS = [
    "non verifie",
    "confirm",
    "statut",
    "lacune",
    "recommandation",
    "conclusion",
    "dois-je collecter",
    "dois je collecter",
]


# ============================================================
# 3. DÉTECTION DES FICHIERS ET CONTRÔLES
# ============================================================

FILE_PATTERN = re.compile(
    r"\b[\w.-]+\.(?:yml|yaml|json|md|pdf|py)\b",
    re.IGNORECASE,
)

# Identifiant de contrôle NIST SSDF, par exemple PW.7.2,
# PO.3.3, RV.1.1 ou PS.2.1.
CONTROL_PATTERN = re.compile(
    r"\b(?:PW|PO|RV|PS)\.\d+(?:\.\d+)?\b",
    re.IGNORECASE,
)


# ============================================================
# 4. OUTIL INTERNE
# ============================================================

def _contains_any(text: str, keywords: list) -> bool:
    """Indiquer si le texte contient au moins un mot-clé."""

    return any(keyword in text for keyword in keywords)


# ============================================================
# 5. IDENTIFICATION DE L'INTENTION
# ============================================================

def classify_intent(
    question: str,
    history: list | None = None
) -> str:
    """
    Identifier l'intention de l'utilisateur.

    Retours possibles :
    - general : question générale ou définition
    - document : recherche ou explication documentaire
    - audit : évaluation de conformité ou analyse d'audit
    - followup : question complémentaire liée au contexte
    """

    normalized = normalize_text(question)

    if not normalized:
        return "general"

    has_file = bool(FILE_PATTERN.search(normalized))

    # --------------------------------------------------------
    # PRIORITÉ 1 : QUESTION GÉNÉRALE EXPLICITE
    # --------------------------------------------------------

    # Une demande de définition ne doit pas devenir un audit
    # simplement parce qu'elle contient CodeQL, NIST ou SSDF.
    # Si un nom de fichier est présent, la question porte sur
    # ce document : « À quoi sert ci.yml ? » est documentaire.
    if not has_file and _contains_any(
        normalized,
        GENERAL_KEYWORDS
    ):
        return "general"

    # --------------------------------------------------------
    # PRIORITÉ 2 : QUESTION DE SUIVI
    # --------------------------------------------------------

    if history:

        if _contains_any(normalized, FOLLOWUP_KEYWORDS):
            return "followup"

        # Vocabulaire des résultats d'audit (statuts, lacunes,
        # recommandations, conclusion).
        if _contains_any(normalized, FOLLOWUP_CONTEXT_TERMS):
            return "followup"

        # Une question qui commence par une reprise
        # (« Et pour PW.8.2 ? ») dépend de la conversation.
        if re.match(
            r"^(et|alors|donc)\s+",
            normalized
        ):
            return "followup"

    # --------------------------------------------------------
    # PRIORITÉ 3 : DEMANDE D'AUDIT EXPLICITE
    # --------------------------------------------------------

    if _contains_any(normalized, AUDIT_KEYWORDS):
        return "audit"

    # --------------------------------------------------------
    # PRIORITÉ 4 : RECHERCHE DOCUMENTAIRE
    # --------------------------------------------------------

    if _contains_any(normalized, DOCUMENT_KEYWORDS):
        return "document"

    # La présence d'un nom de fichier indique généralement
    # une demande portant sur un document précis.
    if has_file:
        return "document"

    # --------------------------------------------------------
    # PRIORITÉ 5 : RÉFÉRENCE À UN CONTRÔLE NIST
    # --------------------------------------------------------

    # Un identifiant de contrôle seul peut être une demande
    # d'analyse de ce contrôle dans le contexte du projet.
    if CONTROL_PATTERN.search(normalized):
        return "audit"

    # --------------------------------------------------------
    # PRIORITÉ 6 : COMPORTEMENT PAR DÉFAUT
    # --------------------------------------------------------

    # Ne jamais supposer qu'une question est un audit
    # uniquement parce qu'elle parle de sécurité.
    return "general"