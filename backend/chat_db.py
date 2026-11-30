
# backend/chat_db.py

import json
import sqlite3
import uuid

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


# --------------------------------------------------
# DATABASE CONFIGURATION
# --------------------------------------------------

DB_PATH = Path(__file__).resolve().parent / "data" / "chat_history.sqlite3"

DEFAULT_TITLE = "Nouvelle conversation"


def get_current_time():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    try:
        yield conn
    finally:
        conn.close()


# --------------------------------------------------
# INITIALIZE DATABASE
# --------------------------------------------------

def init_db():
    with get_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',

                FOREIGN KEY (conversation_id)
                    REFERENCES conversations(id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_messages_conversation
                ON messages(conversation_id, id);

            CREATE INDEX IF NOT EXISTS idx_conversations_updated
                ON conversations(updated_at);
        """)


# --------------------------------------------------
# CONVERSATIONS
# --------------------------------------------------

def create_conversation(title=DEFAULT_TITLE):
    conversation_id = str(uuid.uuid4())
    now = get_current_time()

    with get_connection() as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO conversations (id, title, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (conversation_id, title, now, now)
            )

    return {
        "id": conversation_id,
        "title": title,
        "created_at": now,
        "updated_at": now,
        "last_message": None
    }


def list_conversations():
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT
                c.id,
                c.title,
                c.created_at,
                c.updated_at,
                (
                    SELECT m.content
                    FROM messages m
                    WHERE m.conversation_id = c.id
                    ORDER BY m.id DESC
                    LIMIT 1
                ) AS last_message

            FROM conversations c
            ORDER BY c.updated_at DESC
        """).fetchall()

    return [dict(row) for row in rows]


def get_conversation(conversation_id):
    with get_connection() as conn:
        conversation = conn.execute(
            """
            SELECT id, title, created_at, updated_at
            FROM conversations
            WHERE id = ?
            """,
            (conversation_id,)
        ).fetchone()

        if conversation is None:
            return None

        messages = conn.execute(
            """
            SELECT id, role, content, created_at, metadata_json
            FROM messages
            WHERE conversation_id = ?
            ORDER BY id ASC
            """,
            (conversation_id,)
        ).fetchall()

    result = dict(conversation)
    result["messages"] = []

    for message in messages:
        message = dict(message)

        try:
            metadata = json.loads(message.pop("metadata_json"))
        except (json.JSONDecodeError, TypeError):
            metadata = {}

        message["metadata"] = metadata
        result["messages"].append(message)

    return result


# --------------------------------------------------
# SAVE MESSAGES
# --------------------------------------------------

def generate_title(question, max_length=60):
    title = " ".join(question.strip().split())

    if len(title) > max_length:
        title = title[:max_length - 3].rstrip() + "..."

    return title or DEFAULT_TITLE


def save_message(
    conversation_id,
    role,
    content,
    metadata=None
):
    if role not in ("user", "assistant"):
        raise ValueError("Role must be user or assistant")

    message_time = get_current_time()

    metadata_json = json.dumps(
        metadata or {},
        ensure_ascii=False
    )

    with get_connection() as conn:
        with conn:
            conversation = conn.execute(
                """
                SELECT title
                FROM conversations
                WHERE id = ?
                """,
                (conversation_id,)
            ).fetchone()

            if conversation is None:
                raise ValueError("Conversation not found")

            # Automatically generate the conversation title
            # from its first user question.
            if role == "user":
                user_count = conn.execute(
                    """
                    SELECT COUNT(*) AS count
                    FROM messages
                    WHERE conversation_id = ?
                    AND role = 'user'
                    """,
                    (conversation_id,)
                ).fetchone()["count"]

                if (
                    user_count == 0
                    and conversation["title"] == DEFAULT_TITLE
                ):
                    new_title = generate_title(content)

                    conn.execute(
                        """
                        UPDATE conversations
                        SET title = ?
                        WHERE id = ?
                        """,
                        (new_title, conversation_id)
                    )

            conn.execute(
                """
                INSERT INTO messages (
                    conversation_id,
                    role,
                    content,
                    created_at,
                    metadata_json
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    conversation_id,
                    role,
                    content,
                    message_time,
                    metadata_json
                )
            )

            conn.execute(
                """
                UPDATE conversations
                SET updated_at = ?
                WHERE id = ?
                """,
                (message_time, conversation_id)
            )


# --------------------------------------------------
# CHAT CONTEXT FOR RAG
# --------------------------------------------------

def get_chat_history(conversation_id, limit=8):
    """
    Returns the last messages in chronological order
    for the RAG model's conversation context.
    """

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT role, content
            FROM messages
            WHERE conversation_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (conversation_id, limit)
        ).fetchall()

    # SQL returns newest first; RAG needs oldest first.
    history = [
        {"role": row["role"], "content": row["content"]}
        for row in reversed(rows)
    ]

    return history


# --------------------------------------------------
# RENAME CONVERSATION
# --------------------------------------------------

def rename_conversation(conversation_id, new_title):
    new_title = new_title.strip()

    if not new_title:
        raise ValueError("Title cannot be empty")

    with get_connection() as conn:
        with conn:
            cursor = conn.execute(
                """
                UPDATE conversations
                SET title = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_title, get_current_time(), conversation_id)
            )

    return cursor.rowcount > 0


# --------------------------------------------------
# DELETE CONVERSATION
# --------------------------------------------------

def delete_conversation(conversation_id):
    with get_connection() as conn:
        with conn:
            cursor = conn.execute(
                """
                DELETE FROM conversations
                WHERE id = ?
                """,
                (conversation_id,)
            )

    return cursor.rowcount > 0
