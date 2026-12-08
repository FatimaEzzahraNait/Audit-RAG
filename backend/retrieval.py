
import re
import unicodedata

from collections import defaultdict


# ============================================================
# 1. NORMALISATION DU TEXTE
# ============================================================

def normalize_text(text: str) -> str:
    """
    Normalise le texte :
    - minuscules ;
    - suppression des accents ;
    - espaces normalisés.
    """

    text = unicodedata.normalize(
        "NFKD",
        str(text or ""),
    )

    text = "".join(
        char
        for char in text
        if not unicodedata.combining(char)
    )

    return " ".join(
        text.lower().split()
    )


def tokenize(text: str) -> list[str]:
    """
    Transforme le texte en tokens.

    Les identifiants techniques tels que PW.7.2
    et les noms de fichiers sont conservés.
    """

    normalized = normalize_text(text)

    return re.findall(
        r"[\w.-]+",
        normalized,
        flags=re.UNICODE,
    )


# ============================================================
# 2. CONSTRUCTION DES FILTRES CHROMADB
# ============================================================

def build_where_filter(
    source_types=None,
    source_paths=None,
):
    """
    Construit un filtre ChromaDB.

    Les deux critères sont combinés avec AND :
    le document doit respecter les deux conditions.
    """

    conditions = []

    if source_types:
        conditions.append({
            "source_type": {
                "$in": list(source_types),
            }
        })

    if source_paths:
        conditions.append({
            "source_path": {
                "$in": list(source_paths),
            }
        })

    if not conditions:
        return None

    if len(conditions) == 1:
        return conditions[0]

    return {
        "$and": conditions,
    }


# ============================================================
# 3. RECHERCHE VECTORIELLE
# ============================================================

def vector_search(
    question: str,
    collection,
    embedding_model,
    top_k: int = 8,
    where=None,
):
    """
    Recherche les passages sémantiquement proches.

    Le modèle d'embedding transforme la question
    en vecteur numérique.

    ChromaDB compare ensuite ce vecteur aux vecteurs
    enregistrés dans la collection.
    """

    if not question or not question.strip():
        return []

    if top_k <= 0:
        return []

    if collection.count() == 0:
        return []

    query_embedding = embedding_model.encode(
        question,
        normalize_embeddings=True,
    ).tolist()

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

    results = collection.query(
        **query_arguments
    )

    ids = (results.get("ids") or [[]])[0]

    documents = (
        results.get("documents") or [[]]
    )[0]

    metadatas = (
        results.get("metadatas") or [[]]
    )[0]

    distances = (
        results.get("distances") or [[]]
    )[0]

    passages = []

    for rank, chunk_id in enumerate(ids):

        document = (
            documents[rank]
            if rank < len(documents)
            else ""
        )

        metadata = (
            metadatas[rank]
            if rank < len(metadatas)
            else {}
        )

        distance = (
            distances[rank]
            if rank < len(distances)
            else None
        )

        passages.append({
            "id": chunk_id,
            "document": document or "",
            "metadata": metadata or {},
            "distance": distance,
            "vector_rank": rank + 1,
        })

    return passages


# ============================================================
# 4. RECHERCHE LEXICALE
# ============================================================

def lexical_search(
    question: str,
    collection,
    top_k: int = 8,
    where=None,
):
    """
    Recherche les passages contenant les termes
    importants de la question.

    Cette méthode complète la recherche vectorielle.
    """

    if not question or not question.strip():
        return []

    if top_k <= 0:
        return []

    question_tokens = set(
        tokenize(question)
    )

    stop_words = {
        "le", "la", "les", "un", "une", "des",
        "du", "de", "dans", "sur", "avec",
        "est", "sont", "et", "ou", "que",
        "qui", "quoi", "comment", "pourquoi",
        "ce", "cette", "ces", "mon", "ma",
        "mes", "au", "aux", "en", "par",
        "the", "is", "are", "what", "how",
        "and", "or", "with", "from",
        "explique", "donne", "montre",
        "resume", "résume", "please",
    }

    question_tokens = {
        token
        for token in question_tokens
        if token not in stop_words
    }

    if not question_tokens:
        return []

    query_arguments = {
        "include": [
            "documents",
            "metadatas",
        ],
    }

    if where is not None:
        query_arguments["where"] = where

    stored = collection.get(
        **query_arguments
    )

    ids = stored.get("ids") or []
    documents = stored.get("documents") or []
    metadatas = stored.get("metadatas") or []

    normalized_question = normalize_text(question)

    scored_passages = []

    for index, document in enumerate(documents):

        if not document:
            continue

        metadata = (
            metadatas[index]
            if index < len(metadatas)
            else {}
        ) or {}

        searchable_text = " ".join([
            str(document),
            str(metadata.get("source_path", "")),
            str(metadata.get("source", "")),
            str(metadata.get("source_type", "")),
        ])

        normalized_document = normalize_text(
            searchable_text
        )

        document_tokens = set(
            tokenize(searchable_text)
        )

        matching_terms = (
            question_tokens & document_tokens
        )

        if not matching_terms:
            continue

        score = (
            len(matching_terms)
            / max(1, len(question_tokens))
        )

        # Bonus pour une expression exacte.
        if (
            normalized_question
            and normalized_question in normalized_document
        ):
            score += 1.0

        # Bonus pour les identifiants et termes techniques.
        for token in matching_terms:

            if (
                re.search(r"[0-9]", token)
                or "." in token
                or "-" in token
            ):
                score += 0.5

        scored_passages.append({
            "id": ids[index],
            "document": document,
            "metadata": metadata,
            "lexical_score": score,
        })

    scored_passages.sort(
        key=lambda item: item["lexical_score"],
        reverse=True,
    )

    return scored_passages[:top_k]


# ============================================================
# 5. FUSION RECIPROCAL RANK FUSION
# ============================================================

def reciprocal_rank_fusion(
    vector_results,
    lexical_results,
    k: int = 60,
):
    """
    Fusionne les résultats vectoriels et lexicaux.

    RRF donne un meilleur classement aux passages
    qui apparaissent dans plusieurs recherches
    et qui sont bien classés.
    """

    combined = {}

    def add_results(results, rank_key):

        for rank, passage in enumerate(
            results,
            start=1,
        ):

            chunk_id = passage["id"]

            if chunk_id not in combined:
                combined[chunk_id] = {
                    **passage,
                    "retrieval_score": 0.0,
                    "vector_rank": None,
                    "lexical_rank": None,
                }

            combined[chunk_id]["retrieval_score"] += (
                1.0 / (k + rank)
            )

            combined[chunk_id][rank_key] = rank

            if passage.get("distance") is not None:
                combined[chunk_id]["distance"] = (
                    passage["distance"]
                )

    add_results(
        vector_results,
        "vector_rank",
    )

    add_results(
        lexical_results,
        "lexical_rank",
    )

    return sorted(
        combined.values(),
        key=lambda item: item["retrieval_score"],
        reverse=True,
    )


# ============================================================
# 6. RECHERCHE HYBRIDE PRINCIPALE
# ============================================================

def hybrid_search(
    question: str,
    collection,
    embedding_model,
    top_k: int = 8,
    source_types=None,
    source_paths=None,
    candidate_k: int | None = None,
):
    """
    Pipeline de recherche hybride :

    1. Construction des filtres.
    2. Recherche vectorielle.
    3. Recherche lexicale.
    4. Fusion RRF.
    5. Normalisation des sources.
    """

    if not question or not question.strip():
        return []

    if top_k <= 0:
        return []

    if collection.count() == 0:
        return []

    where = build_where_filter(
        source_types=source_types,
        source_paths=source_paths,
    )

    # Recherche vectorielle.
    vector_results = vector_search(
        question=question,
        collection=collection,
        embedding_model=embedding_model,
        top_k=top_k * 2,
        where=where,
    )

    # Recherche lexicale.
    lexical_results = lexical_search(
        question=question,
        collection=collection,
        top_k=top_k * 2,
        where=where,
    )

    # Fusion.
    fused_results = reciprocal_rank_fusion(
        vector_results,
        lexical_results,
    )

    final_results = []

    # Elargir le pool avant le controle de provenance.
    candidate_limit = max(top_k, int(candidate_k or top_k))

    for rank, item in enumerate(
        fused_results[:candidate_limit],
        start=1,
    ):

        metadata = item.get("metadata") or {}

        final_results.append({
            "id": item["id"],
            "rank": rank,

            "source": metadata.get(
                "source",
                "Source inconnue",
            ),

            "source_path": metadata.get(
                "source_path",
                "",
            ),

            "source_type": metadata.get(
                "source_type",
                "unknown",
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
                "unknown",
            ),

            "repository_state": metadata.get(
                "repository_state",
                "unknown",
            ),

            "sha256": metadata.get(
                "sha256",
                "unknown",
            ),

            "standard": metadata.get(
                "standard",
                "none",
            ),

            "version": metadata.get(
                "version",
                "not_applicable",
            ),

            "distance": item.get("distance"),

            "retrieval_score": item.get(
                "retrieval_score",
                0.0,
            ),

            "lexical_rank": item.get(
                "lexical_rank"
            ),

            "vector_rank": item.get(
                "vector_rank"
            ),

            "excerpt": item.get(
                "document",
                "",
            ),
        })

    return final_results
