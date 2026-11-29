
import os
from pathlib import Path

import requests
import streamlit as st
from dotenv import load_dotenv


# ============================================================
# 1. CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="AuditRAG | DevSecOps",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# 2. STYLE — DESIGN SYSTEM
# ============================================================

st.markdown(
    """
    <style>
    /* ---- Global ---- */
    .stApp {
        background-color: #F5F7FA;
        color: #20252B;
    }

    [data-testid="stHeader"] {
        background: transparent;
    }

    h1, h2, h3 {
        color: #163A63 !important;
        font-weight: 650 !important;
    }

    p, li {
        color: #374151;
    }

    /* ---- Sidebar ---- */
    [data-testid="stSidebar"] {
        background-color: #FFFFFF;
        border-right: 1px solid #E2E8F0;
    }

    [data-testid="stSidebar"] > div:first-child {
        padding-top: 1.2rem;
    }

    [data-testid="stSidebar"] h1 {
        color: #163A63 !important;
    }

    /* ---- Buttons ---- */
    .stButton > button {
        border-radius: 10px;
        border: 1px solid #D8E2EC;
        background-color: #FFFFFF;
        color: #163A63;
        font-weight: 550;
        transition: 0.2s ease;
    }

    .stButton > button:hover {
        border-color: #3478B8;
        color: #3478B8;
        background-color: #F0F6FC;
    }

    /* ---- Chat input ---- */
    [data-testid="stChatInput"] {
        border-radius: 16px;
    }

    /* ---- Chat messages ---- */
    [data-testid="stChatMessage"] {
        border-radius: 14px;
        padding: 0.8rem;
        margin-bottom: 0.5rem;
    }

    /* ---- Cards ---- */
    .audit-card {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 14px;
        padding: 1.2rem;
        margin-bottom: 0.8rem;
    }

    .audit-card-title {
        color: #163A63;
        font-size: 1.05rem;
        font-weight: 650;
        margin-bottom: 0.5rem;
    }

    .audit-card-description {
        color: #64748B;
        font-size: 0.9rem;
    }

    .hero-box {
        background: linear-gradient(135deg, #163A63, #3478B8);
        color: white;
        padding: 1.7rem;
        border-radius: 18px;
        margin-bottom: 1rem;
    }

    .hero-box h2 {
        color: white !important;
    }

    .hero-box p {
        color: #E8F1FA !important;
    }

    .small-label {
        color: #64748B;
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }

    /* ---- Metric styling ---- */
    [data-testid="stMetric"] {
        background: #FFFFFF;
        padding: 1rem;
        border: 1px solid #E2E8F0;
        border-radius: 12px;
    }

    /* ---- Expanders ---- */
    [data-testid="stExpander"] {
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        background: #FFFFFF;
    }

    /* ---- Status text ---- */
    .status-note {
        color: #64748B;
        font-size: 0.85rem;
    }

    /* ---- Footer ---- */
    .footer {
        text-align: center;
        color: #94A3B8;
        font-size: 0.8rem;
        padding-top: 1rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# 3. SESSION STATE
# ============================================================

if "messages" not in st.session_state:
    st.session_state.messages = []

if "latest_result" not in st.session_state:
    st.session_state.latest_result = None

if "pending_question" not in st.session_state:
    st.session_state.pending_question = None


# ============================================================
# 4. BACKEND COMMUNICATION
# ============================================================

def get_status():
    """Retrieve the backend and vector database status."""

    try:
        response = requests.get(
            f"{API_URL}/status",
            timeout=10,
        )

        response.raise_for_status()
        return response.json()

    except requests.RequestException:
        return None


def ask_backend(question, history):
    """Send a question and conversation history to the RAG backend."""

    payload = {
        "question": question,
        "history": history[-8:],
    }

    response = requests.post(
        f"{API_URL}/ask",
        json=payload,
        timeout=240,
    )

    response.raise_for_status()
    return response.json()


# ============================================================
# 5. SOURCE DISPLAY
# ============================================================

def show_sources(sources):
    """Display the retrieved sources and their excerpts."""

    if not sources:
        st.info("Aucune source documentaire retournée.")
        return

    with st.expander(
        f"📚 Sources et preuves documentaires ({len(sources)})",
        expanded=False,
    ):

        for index, source in enumerate(sources, start=1):

            source_name = source.get(
                "source",
                "Source inconnue",
            )

            start_line = source.get("start_line", "?")
            end_line = source.get("end_line", "?")
            rank = source.get("rank", index)

            title = (
                f"Source {rank} · {source_name} "
                f"(lignes {start_line}-{end_line})"
            )

            st.markdown(f"**{title}**")

            col1, col2 = st.columns(2)

            with col1:
                st.caption(
                    f"Type : {source.get('source_type', 'Non précisé')}"
                )

            with col2:
                distance = source.get("distance")

                if distance is not None:
                    st.caption(f"Distance : {distance}")

            commit = source.get("commit")

            if commit:
                st.caption(f"Commit : {commit}")

            excerpt = source.get("excerpt", "")

            if excerpt:
                st.code(excerpt, language=None)
            else:
                st.caption("Aucun extrait disponible.")

            if index < len(sources):
                st.divider()


# ============================================================
# 6. AUDIT DETAILS
# ============================================================

def show_audit_details(result):
    """Display additional audit information."""

    audit_status = result.get("audit_status")
    evidence_status = result.get("evidence_status")
    gaps = result.get("gaps", [])
    recommendations = result.get("recommendations", [])

    if audit_status:
        st.markdown("##### 🔎 Statut de l'analyse")
        st.info(audit_status)

    if evidence_status:
        st.markdown("##### 📋 État des preuves")
        st.info(evidence_status)

    if gaps:
        st.markdown("##### ⚠️ Lacunes identifiées")

        for gap in gaps:
            st.markdown(f"- {gap}")

    if recommendations:
        st.markdown("##### 💡 Recommandations")

        for recommendation in recommendations:
            st.markdown(f"- {recommendation}")


# ============================================================
# 7. MESSAGE DISPLAY
# ============================================================

def show_message(message):
    """Display a chat message and its metadata."""

    with st.chat_message(message["role"]):

        st.markdown(message["content"])

        if message["role"] == "assistant":

            intent = message.get("intent", "unknown")

            intent_labels = {
                "general": "Question générale",
                "document": "Recherche documentaire",
                "audit": "Analyse d'audit",
                "followup": "Question de suivi",
                "error": "Erreur",
            }

            st.caption(
                f"Type de réponse : "
                f"{intent_labels.get(intent, intent)}"
            )

            if intent in ("audit", "followup"):
                show_audit_details(message)

            show_sources(message.get("sources", []))


# ============================================================
# 8. PROCESS QUESTION
# ============================================================

def process_question(question):
    """Process a question, update the conversation and call the backend."""

    # Build history before adding the current question
    history = [
        {
            "role": message["role"],
            "content": message["content"],
        }
        for message in st.session_state.messages
        if message["role"] in ("user", "assistant")
    ][-8:]

    # Add user message
    st.session_state.messages.append({
        "role": "user",
        "content": question,
        "sources": [],
    })

    try:

        with st.spinner("AuditRAG analyse ta question..."):

            result = ask_backend(question, history)

        assistant_message = {
            "role": "assistant",
            "content": result.get(
                "answer",
                "Aucune réponse générée.",
            ),
            "sources": result.get("sources", []),
            "intent": result.get("intent", "unknown"),
            "audit_status": result.get("audit_status"),
            "evidence_status": result.get("evidence_status"),
            "gaps": result.get("gaps", []),
            "recommendations": result.get("recommendations", []),
        }

        st.session_state.messages.append(assistant_message)
        st.session_state.latest_result = result

    except requests.RequestException as error:

        error_message = {
            "role": "assistant",
            "content": (
                "Une erreur est survenue lors de la communication "
                "avec le backend.\n\n"
                "Vérifie que FastAPI est démarré et que l'URL "
                "du backend est correcte.\n\n"
                f"Détail technique : `{error}`"
            ),
            "sources": [],
            "intent": "error",
        }

        st.session_state.messages.append(error_message)


# ============================================================
# 9. SYSTEM STATUS
# ============================================================

status = get_status()

backend_available = status is not None
rag_ready = bool(status and status.get("ready"))


# ============================================================
# 10. SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown(
        """
        <div style="padding-bottom: 0.3rem;">
            <h1 style="margin-bottom:0;">🛡️ AuditRAG</h1>
            <p style="color:#64748B;margin-top:0;">
                DevSecOps Security Assistant
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.divider()

    if st.button(
        "＋ Nouvelle conversation",
        use_container_width=True,
    ):

        st.session_state.messages = []
        st.session_state.latest_result = None
        st.session_state.pending_question = None

        st.rerun()

    st.markdown("### Navigation")

    page = st.radio(
        "Pages",
        [
            "Vue d'ensemble",
            "Assistant",
            "Base documentaire",
            "Analyse d'audit",
        ],
        label_visibility="collapsed",
    )

    st.divider()

    st.markdown("### État du système")

    if not backend_available:

        st.error("● Backend indisponible")

        st.caption(
            "Impossible de joindre l'API FastAPI."
        )

    elif not rag_ready:

        st.warning("● Backend disponible")

        st.caption(
            "Le moteur RAG n'est pas encore prêt."
        )

    else:

        st.success("● Système opérationnel")

        st.caption(
            "Backend et base documentaire disponibles."
        )

        st.metric(
            "Passages indexés",
            status.get("indexed_chunks", 0),
        )

        st.caption(
            f"Modèle : {status.get('model', 'Non précisé')}"
        )

    st.divider()

    st.markdown("### Projet")

    st.caption("Repository")
    st.write("OWASP Juice Shop")

    st.caption("Référentiel")
    st.write("NIST SP 800-218 — SSDF")

    st.divider()

    st.caption(
        "AuditRAG DevSecOps · Prototype de recherche"
    )


# ============================================================
# 11. PAGE — OVERVIEW
# ============================================================

if page == "Vue d'ensemble":

    st.markdown(
        """
        <div class="hero-box">
            <h2>AuditRAG DevSecOps</h2>
            <p>
                Un assistant intelligent pour comprendre les pratiques
                DevSecOps, rechercher des preuves techniques et soutenir
                les audits de sécurité.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("## Vue d'ensemble")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric(
            "Backend API",
            "Disponible" if backend_available else "Indisponible",
        )

    with col2:
        st.metric(
            "Passages indexés",
            status.get("indexed_chunks", 0) if status else 0,
        )

    with col3:
        st.metric(
            "Modèle IA",
            status.get("model", "Non disponible") if status else "N/A",
        )

    st.divider()

    st.markdown("## Que peux-tu faire avec AuditRAG ?")

    col1, col2 = st.columns(2)

    with col1:

        st.markdown(
            """
            <div class="audit-card">
                <div class="audit-card-title">💬 Assistant IA</div>
                <div class="audit-card-description">
                    Pose des questions, demande des explications
                    techniques et approfondis les concepts DevSecOps.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
            <div class="audit-card">
                <div class="audit-card-title">📚 Recherche documentaire</div>
                <div class="audit-card-description">
                    Explore les documents indexés, les standards
                    de sécurité et les configurations du repository.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col2:

        st.markdown(
            """
            <div class="audit-card">
                <div class="audit-card-title">🔍 Audit de sécurité</div>
                <div class="audit-card-description">
                    Analyse les contrôles, les preuves disponibles,
                    les lacunes et les recommandations.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
            <div class="audit-card">
                <div class="audit-card-title">🧾 Traçabilité</div>
                <div class="audit-card-description">
                    Consulte les sources et extraits utilisés
                    pour justifier les réponses du système.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()

    st.markdown("## Projet analysé")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Repository**")
        st.write("OWASP Juice Shop")

    with col2:
        st.markdown("**Standard de référence**")
        st.write("NIST SP 800-218 — Secure Software Development Framework")

    st.info(
        "AuditRAG est un outil d'assistance. Les observations, "
        "preuves et conclusions de conformité doivent être validées "
        "par un auditeur humain."
    )


# ============================================================
# 12. PAGE — ASSISTANT
# ============================================================

elif page == "Assistant":

    st.markdown("## 💬 Assistant DevSecOps")

    st.caption(
        "Pose une question technique, recherche une information "
        "dans le corpus ou demande une analyse d'audit."
    )

    # Welcome screen when no messages exist
    if not st.session_state.messages:

        st.markdown(
            """
            <div style="text-align:center;padding:2rem 0 1rem 0;">
                <h2>Comment puis-je t'aider ?</h2>
                <p style="color:#64748B;">
                    Interroge tes documents et explore ton audit DevSecOps.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        col1, col2 = st.columns(2)

        with col1:

            if st.button(
                "🔎  Analyser les workflows CI/CD",
                use_container_width=True,
            ):
                st.session_state.pending_question = (
                    "Quels tests et contrôles de sécurité "
                    "sont exécutés dans les workflows CI/CD ?"
                )
                st.rerun()

            if st.button(
                "📚  Expliquer le NIST SSDF",
                use_container_width=True,
            ):
                st.session_state.pending_question = (
                    "Explique-moi le NIST SSDF et son objectif "
                    "dans un audit DevSecOps."
                )
                st.rerun()

        with col2:

            if st.button(
                "🛡️  Examiner PW.7.2",
                use_container_width=True,
            ):
                st.session_state.pending_question = (
                    "Analyse le contrôle NIST SSDF PW.7.2 "
                    "et identifie les preuves disponibles dans le repository."
                )
                st.rerun()

            if st.button(
                "⚠️  Identifier les lacunes",
                use_container_width=True,
            ):
                st.session_state.pending_question = (
                    "Quelles sont les principales lacunes de sécurité "
                    "que tu peux identifier dans le repository ?"
                )
                st.rerun()

    # Display conversation
    for message in st.session_state.messages:
        show_message(message)

    # User input
    question = st.chat_input(
        "Pose ta question à AuditRAG..."
    )

    # If a suggestion button was used, process its question
    if st.session_state.pending_question:

        question = st.session_state.pending_question
        st.session_state.pending_question = None

    # Process user input
    if question:

        process_question(question)
        st.rerun()


# ============================================================
# 13. PAGE — DOCUMENTS
# ============================================================

elif page == "Base documentaire":

    st.markdown("## 📚 Base documentaire")

    st.caption(
        "Sources utilisées par AuditRAG pour la recherche "
        "documentaire et l'assistance à l'audit."
    )

    st.divider()

    st.markdown("### Corpus actuel")

    col1, col2 = st.columns(2)

    with col1:

        st.markdown("#### 📖 Standards de sécurité")

        st.markdown(
            """
            - NIST SP 800-218 — SSDF
            - Mapping local des contrôles SSDF
            """
        )

        st.markdown("#### 📁 Repository")

        st.markdown(
            """
            - Workflows GitHub Actions
            - `ci.yml`
            - `codeql-analysis.yml`
            - `pr-compliance.yml`
            - Autres fichiers de configuration indexés
            """
        )

    with col2:

        st.markdown("#### 📝 Documentation")

        st.markdown(
            """
            - Guide méthodologique d'audit
            - Documentation technique
            - Mapping des contrôles
            """
        )

        st.markdown("#### 🔗 Sources")

        st.markdown(
            """
            - Sources officielles
            - Documentation du repository
            - Documents locaux
            """
        )

    st.divider()

    st.markdown("### État de l'index")

    if status:

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric(
                "Statut",
                "Prêt" if status.get("ready") else "Non prêt",
            )

        with col2:
            st.metric(
                "Passages indexés",
                status.get("indexed_chunks", 0),
            )

        with col3:
            st.metric(
                "Modèle",
                status.get("model", "Non précisé"),
            )

        with st.expander("Détails techniques du backend"):

            st.json(status)

    else:

        st.error(
            "Impossible de récupérer l'état de la base documentaire."
        )

    st.warning(
        "Un document présent dans la base n'est pas automatiquement "
        "une preuve de conformité. Les preuves doivent être examinées "
        "et leur origine vérifiée."
    )


# ============================================================
# 14. PAGE — AUDIT
# ============================================================

elif page == "Analyse d'audit":

    st.markdown("## 🔍 Analyse d'audit")

    st.caption(
        "Résumé de la dernière analyse d'audit effectuée "
        "dans l'espace Assistant."
    )

    result = st.session_state.latest_result

    if (
        result is None
        or result.get("intent") not in ("audit", "followup")
    ):

        st.markdown(
            """
            <div class="audit-card">
                <div class="audit-card-title">
                    Aucune analyse disponible
                </div>
                <div class="audit-card-description">
                    Commence par poser une question d'audit
                    dans l'espace Assistant.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Ouvrir l'assistant"):

            # Return to Assistant page
            st.session_state.pending_question = (
                "Analyse les contrôles de sécurité du repository "
                "et identifie les preuves disponibles."
            )

            st.rerun()

    else:

        st.markdown("### Question analysée")

        st.write(
            result.get(
                "question",
                "Question non disponible",
            )
        )

        st.divider()

        col1, col2 = st.columns(2)

        with col1:

            st.markdown("#### Contrôle")

            st.write(
                result.get("control") or "Non identifié"
            )

        with col2:

            st.markdown("#### Statut")

            st.write(
                result.get(
                    "audit_status",
                    "Non précisé",
                )
            )

        st.divider()

        st.markdown("### Observations")

        st.markdown(result.get("answer", ""))

        show_audit_details(result)

        st.divider()

        show_sources(result.get("sources", []))

        st.info(
            "Cette analyse constitue une aide à l'audit. "
            "Elle ne remplace pas une validation humaine."
        )


# ============================================================
# 15. FOOTER
# ============================================================

st.markdown(
    """
    <div class="footer">
        AuditRAG DevSecOps · AI & Cybersecurity ·
        Assistant d'aide à l'audit
    </div>
    """,
    unsafe_allow_html=True,
)
