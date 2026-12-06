"""Ingestion documentaire AuditRAG-DevSecOps.

Indexe les workflows, les fichiers de description/configuration utiles,
le guide d'audit, le NIST SSDF et un inventaire généré du dépôt.
Les fichiers originaux ne sont jamais modifiés.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import chromadb
from pypdf import PdfReader

from backend.config import (
    BASE_DIR,
    REPO_DIR,
    KNOWLEDGE_DIR,
    DB_DIR,
    COLLECTION_NAME,
)
from backend.rag import get_embedding_model
from backend.structured import yaml_job_line_ranges


CHUNK_SIZE = 35
CHUNK_OVERLAP = 7
MAX_CHUNK_CHARS = 2000
BATCH_SIZE = 32
NIST_PDF = KNOWLEDGE_DIR / "standards" / "NIST_SP_800-218_FR.pdf"

EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "dist", "build",
    "coverage", "__pycache__", ".angular", ".next", ".cache",
    "encryptionkeys",
}

# Fichiers sensibles exclus de l'inventaire documentaire.
# Les chemins sont relatifs ? la racine du d?p?t audit?.
EXCLUDED_FILES = {
    "ctf.key",
    "ftp/incident-support.kdbx",
}

IMPORTANT_ROOT_FILES = {
    "package.json", "README.md", "angular.json", "tsconfig.json",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "docker-compose.test.yml", "pyproject.toml", "requirements.txt",
    "pom.xml", "go.mod", "Cargo.toml", "vite.config.js",
    "vite.config.ts", "webpack.config.js", "webpack.config.ts",
    "server.js", "app.js", "index.js",
}


def get_git_commit(repo_dir: Path | None) -> str:
    if repo_dir is None:
        return "unknown"
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def get_git_state(repo_dir: Path | None) -> str:
    if repo_dir is None:
        return "unknown"
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode != 0:
            return "unknown"
        return "clean" if not result.stdout.strip() else "modified"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def calculate_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _is_excluded(path: Path) -> bool:
    if any(part.casefold() in EXCLUDED_DIRS for part in path.parts):
        return True

    normalized_path = path.as_posix().casefold().removeprefix("./")
    return normalized_path in EXCLUDED_FILES


def build_repository_inventory(repo_dir: Path) -> str:
    """Génère un inventaire descriptif, sans prétendre décrire la logique métier."""
    files: list[Path] = []
    for current_root, dir_names, file_names in os.walk(repo_dir):
        # Évite de parcourir les dépendances et artefacts volumineux.
        dir_names[:] = [name for name in dir_names if name not in EXCLUDED_DIRS]
        current = Path(current_root)
        for file_name in file_names:
            path = current / file_name
            try:
                relative = path.relative_to(repo_dir)
            except ValueError:
                continue
            if not _is_excluded(relative):
                files.append(relative)

    extensions = Counter(
        path.suffix.lower() or "[sans extension]"
        for path in files
    )
    root_dirs = sorted(
        p.name for p in repo_dir.iterdir()
        if p.is_dir() and p.name not in EXCLUDED_DIRS
    )
    root_files = sorted(
        p.name for p in repo_dir.iterdir()
        if p.is_file() and not _is_excluded(p.relative_to(repo_dir))
    )

    lines = [
        f"Inventaire local du dépôt : {repo_dir.name}",
        "Ce document est généré à partir des chemins présents dans le dépôt local.",
        "Il décrit la structure et les extensions observées, pas le comportement des fichiers.",
        f"Nombre de fichiers recensés (hors répertoires exclus) : {len(files)}",
        "",
        "Répertoires de premier niveau :",
    ]
    lines.extend(f"- {name}/" for name in root_dirs)
    lines.extend(["", "Fichiers de premier niveau :"])
    lines.extend(f"- {name}" for name in root_files)
    lines.extend(["", "Répartition par extension :"])
    lines.extend(
        f"- {extension}: {count} fichier(s)"
        for extension, count in sorted(extensions.items(), key=lambda item: (-item[1], item[0]))
    )
    return "\n".join(lines)


def get_source_files() -> list[dict[str, Any]]:
    if REPO_DIR is None or not REPO_DIR.is_dir():
        raise FileNotFoundError("AUDIT_REPO_PATH est invalide. Vérifie le fichier .env.")

    files: list[dict[str, Any]] = []
    seen: set[Path] = set()

    def add_file(path: Path, source_type: str) -> None:
        resolved = path.resolve()
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            files.append({"path": resolved, "source_type": source_type, "root": REPO_DIR})

    workflow_dir = REPO_DIR / ".github" / "workflows"
    if workflow_dir.is_dir():
        for path in sorted([*workflow_dir.glob("*.yml"), *workflow_dir.glob("*.yaml")]):
            add_file(path, "repository_workflow")

    # Fichiers racine connus et manifestes package.json raisonnablement proches.
    for filename in sorted(IMPORTANT_ROOT_FILES):
        add_file(REPO_DIR / filename, "repository_file")

    for package_file in sorted(REPO_DIR.glob("*/package.json")):
        if not _is_excluded(package_file.relative_to(REPO_DIR)):
            add_file(package_file, "repository_file")

    # Documentation et mapping du projet AuditRAG.
    guide = KNOWLEDGE_DIR / "audit_guide.md"
    if guide.is_file():
        files.append({"path": guide, "source_type": "methodology", "root": BASE_DIR})

    mapping = KNOWLEDGE_DIR / "controls" / "ssdf_mapping.json"
    if mapping.is_file():
        files.append({"path": mapping, "source_type": "control_mapping", "root": BASE_DIR})

    if not NIST_PDF.is_file():
        raise FileNotFoundError(f"PDF NIST introuvable : {NIST_PDF}")
    files.append({"path": NIST_PDF, "source_type": "official_standard", "root": BASE_DIR})

    # Source synthétique explicitement marquée comme inventaire, pas comme fichier du dépôt.
    files.append({
        "virtual": True,
        "source_path": "__generated__/repository_inventory.md",
        "source_type": "repository_inventory",
        "content": build_repository_inventory(REPO_DIR),
    })
    return files


def extract_pdf_pages(pdf_path: Path) -> list[dict[str, Any]]:
    reader = PdfReader(str(pdf_path))
    pages = []
    for page_number, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        if text.strip():
            pages.append({"page": page_number, "text": text})
    if not pages:
        raise ValueError(f"Aucun texte extrait du PDF : {pdf_path}")
    return pages


def split_into_chunks(
    text: str,
    *,
    start_line_offset: int = 0,
    chunk_size: int = CHUNK_SIZE,
    overlap: int = CHUNK_OVERLAP,
    max_chars: int = MAX_CHUNK_CHARS,
):
    """Découpage par lignes avec repli caractère pour les lignes géantes/minifiées."""
    lines = text.splitlines()
    if not lines:
        return

    start = 0
    while start < len(lines):
        end = min(start + chunk_size, len(lines))
        while end > start + 1 and len("\n".join(lines[start:end])) > max_chars:
            end -= 1

        block = "\n".join(lines[start:end]).strip()
        if len(block) > max_chars:
            # Cas d'une seule ligne très longue (JSON minifié, bundle/config minifiée).
            original_line = lines[start]
            cursor = 0
            while cursor < len(original_line):
                piece = original_line[cursor:cursor + max_chars]
                if piece.strip():
                    yield {
                        "start_line": start_line_offset + start + 1,
                        "end_line": start_line_offset + start + 1,
                        "start_char": cursor,
                        "end_char": cursor + len(piece),
                        "text": piece,
                    }
                cursor += max(1, max_chars - 100)
            start += 1
            continue

        if block:
            yield {
                "start_line": start_line_offset + start + 1,
                "end_line": start_line_offset + end,
                "start_char": 0,
                "end_char": None,
                "text": block,
            }
        if end >= len(lines):
            break
        start = max(start + 1, end - overlap)


def split_yaml_into_chunks(text: str):
    """Découpe les workflows par en-tête et par job, avec repli sûr."""
    try:
        sections = yaml_job_line_ranges(text)
    except Exception:
        sections = []

    if not sections:
        yield from split_into_chunks(text)
        return

    for section in sections:
        # Le texte reste exactement celui du YAML original : les numéros de
        # lignes des métadonnées ne sont donc pas décalés par un préfixe ajouté.
        yield from split_into_chunks(
            section["text"],
            start_line_offset=max(0, section["start_line"] - 1),
        )


def _read_file_sections(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".pdf":
        return extract_pdf_pages(path)
    content = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in {".yml", ".yaml"}:
        chunks = list(split_yaml_into_chunks(content))
        return [{"page": 0, "chunks": chunks}]
    return [{"page": 0, "text": content}]


def prepare_documents(files: list[dict[str, Any]]):
    ids: list[str] = []
    documents: list[str] = []
    metadatas: list[dict[str, Any]] = []
    git_commit = get_git_commit(REPO_DIR)
    git_state = get_git_state(REPO_DIR)

    for file_info in files:
        source_type = file_info["source_type"]
        is_virtual = bool(file_info.get("virtual"))

        if is_virtual:
            relative_path = file_info["source_path"]
            file_hash = hashlib.sha256(file_info["content"].encode("utf-8")).hexdigest()
            sections = [{"page": 0, "text": file_info["content"]}]
        else:
            path: Path = file_info["path"]
            root: Path = file_info["root"]
            relative_path = path.relative_to(root).as_posix()
            file_hash = calculate_sha256(path)
            sections = _read_file_sections(path)

        for section in sections:
            page_number = int(section.get("page", 0))
            if "chunks" in section:
                chunks = section["chunks"]
            else:
                chunks = list(split_into_chunks(section.get("text", "")))

            for chunk in chunks:
                chunk_text = str(chunk.get("text", "")).strip()
                if not chunk_text:
                    continue

                if source_type == "official_standard":
                    document_text = (
                        "Référentiel officiel : NIST SP 800-218 SSDF v1.1\n"
                        f"Page PDF : {page_number}\n{chunk_text}"
                    )
                else:
                    document_text = f"Source : {relative_path}\n{chunk_text}"

                commit = git_commit if source_type.startswith("repository") else "not_applicable"
                repository_state = git_state if source_type.startswith("repository") else "not_applicable"
                source_label = relative_path
                if page_number:
                    source_label = f"{relative_path} (page PDF {page_number})"

                start_line = int(chunk.get("start_line", 1))
                end_line = int(chunk.get("end_line", start_line))
                chunk_id_material = "|".join((relative_path, str(page_number), str(start_line), str(end_line), file_hash, chunk_text))
                chunk_id = hashlib.sha256(chunk_id_material.encode("utf-8")).hexdigest()

                metadata = {
                    "source": source_label,
                    "source_path": relative_path,
                    "source_type": source_type,
                    "start_line": start_line,
                    "end_line": end_line,
                    "page": page_number,
                    "commit": commit,
                    "repository_state": repository_state,
                    "sha256": file_hash,
                    "standard": "NIST SP 800-218" if source_type == "official_standard" else "none",
                    "version": "1.1" if source_type == "official_standard" else "not_applicable",
                    "chunk_kind": "yaml_section" if source_type == "repository_workflow" else "text",
                }
                if chunk.get("start_char") is not None:
                    metadata["start_char"] = int(chunk["start_char"])
                if chunk.get("end_char") is not None:
                    metadata["end_char"] = int(chunk["end_char"])

                ids.append(chunk_id)
                documents.append(document_text)
                metadatas.append(metadata)

        print(f"[OK] Document traité : {relative_path}")

    return ids, documents, metadatas


def build_index() -> None:
    print("\n========== AUDITRAG ==========")
    print("Démarrage de l'indexation...\n")

    files = get_source_files()
    if not files:
        raise RuntimeError("Aucun document disponible.")

    ids, documents, metadatas = prepare_documents(files)
    if not documents:
        raise RuntimeError("Aucun contenu textuel exploitable.")

    print(f"\nNombre de sources : {len(files)}")
    print(f"Nombre de chunks : {len(documents)}")

    model = get_embedding_model()
    client = chromadb.PersistentClient(path=str(DB_DIR))
    staging_name = f"{COLLECTION_NAME}_building"
    backup_name = f"{COLLECTION_NAME}_backup"

    names = {c.name if hasattr(c, "name") else c for c in client.list_collections()}
    if staging_name in names:
        client.delete_collection(staging_name)
    if backup_name in names:
        client.delete_collection(backup_name)

    staging = client.create_collection(
        name=staging_name,
        metadata={"description": "AuditRAG DevSecOps — index de staging"},
    )

    try:
        for offset in range(0, len(documents), BATCH_SIZE):
            end = offset + BATCH_SIZE
            batch_docs = documents[offset:end]
            embeddings = model.encode(
                batch_docs,
                batch_size=min(16, len(batch_docs)),
                normalize_embeddings=True,
                show_progress_bar=False,
            ).tolist()
            staging.upsert(
                ids=ids[offset:end],
                documents=batch_docs,
                metadatas=metadatas[offset:end],
                embeddings=embeddings,
            )
            print(f"Indexation : {min(end, len(documents))}/{len(documents)}")
    except Exception:
        client.delete_collection(staging_name)
        raise

    # Remplacement avec rollback possible si le renommage échoue.
    names = {c.name if hasattr(c, "name") else c for c in client.list_collections()}
    old_moved = False
    try:
        if COLLECTION_NAME in names:
            client.get_collection(COLLECTION_NAME).modify(name=backup_name)
            old_moved = True
        staging.modify(name=COLLECTION_NAME)
    except Exception:
        current_names = {c.name if hasattr(c, "name") else c for c in client.list_collections()}
        if old_moved and backup_name in current_names and COLLECTION_NAME not in current_names:
            client.get_collection(backup_name).modify(name=COLLECTION_NAME)
        raise

    current_names = {c.name if hasattr(c, "name") else c for c in client.list_collections()}
    if backup_name in current_names:
        client.delete_collection(backup_name)

    final_collection = client.get_collection(COLLECTION_NAME)
    print("\n========== TERMINÉ ==========")
    print(f"Fichiers/sources indexés : {len(files)}")
    print(f"Passages enregistrés : {final_collection.count()}")
    print(f"Collection : {COLLECTION_NAME}")
    print(f"Commit Git : {get_git_commit(REPO_DIR)}")
    print(f"État du dépôt : {get_git_state(REPO_DIR)}")
    print("================================\n")


if __name__ == "__main__":
    build_index()
