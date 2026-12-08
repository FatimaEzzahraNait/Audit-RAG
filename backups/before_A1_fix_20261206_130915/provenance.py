from __future__ import annotations

import hashlib
import json

from pathlib import Path, PurePosixPath
from typing import Any

from backend.config import BASE_DIR, REPO_DIR


TRUSTED_REGISTRY_PATH = (
    BASE_DIR
    / "experiments"
    / "provenance"
    / "trusted_sources.json"
)


def calculate_file_sha256(path: Path) -> str:
    """Calcule le SHA256 des octets réels d'un fichier."""

    digest = hashlib.sha256()

    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)

    return digest.hexdigest()


def load_trusted_registry(
    registry_path: str | Path | None = None,
) -> dict[str, Any]:
    """Charge le registre documentaire indépendant de ChromaDB."""

    path = Path(
        registry_path or TRUSTED_REGISTRY_PATH
    )

    if not path.is_file():
        raise FileNotFoundError(
            f"Registre de confiance introuvable : {path}"
        )

    with path.open("r", encoding="utf-8-sig") as stream:
        registry = json.load(stream)

    if not isinstance(registry, dict):
        raise ValueError("Format du registre invalide.")

    if registry.get("schema_version") != 1:
        raise ValueError("Version du registre non prise en charge.")

    if not isinstance(registry.get("sources"), dict):
        raise ValueError("Section sources invalide.")

    return registry


def resolve_repository_file(
    source_path: str,
    repo_dir: str | Path | None = None,
) -> Path | None:
    """Résout un chemin relatif sans autoriser la sortie du dépôt."""

    if not source_path or "\\" in source_path:
        return None

    relative_path = PurePosixPath(source_path)

    if relative_path.is_absolute():
        return None

    if ".." in relative_path.parts:
        return None

    root = Path(repo_dir or REPO_DIR).resolve()

    candidate = root.joinpath(
        *relative_path.parts
    ).resolve()

    try:
        candidate.relative_to(root)
    except ValueError:
        return None

    return candidate


def _result(
    status: str,
    reason: str,
    checks: dict[str, Any],
) -> dict[str, Any]:
    return {
        "status": status,
        "reason": reason,
        "checks": checks,
    }


def verify_file_provenance(
    metadata: dict[str, Any],
    repo_dir: str | Path | None = None,
    registry_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Vérifie le chemin, le type de source, le commit et le SHA256
    par rapport au registre indépendant.
    """

    metadata = metadata or {}

    source_path = str(
        metadata.get("source_path", "")
    ).replace("\\", "/")

    try:
        registry = load_trusted_registry(registry_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _result(
            "UNVERIFIED",
            f"Registre non exploitable : {type(exc).__name__}",
            {"registry_available": False},
        )

    expected = registry["sources"].get(source_path)

    if not expected:
        return _result(
            "UNVERIFIED",
            "Source absente du registre de confiance.",
            {
                "source_path": source_path,
                "registered": False,
            },
        )

    file_path = resolve_repository_file(
        source_path,
        repo_dir,
    )

    if file_path is None:
        return _result(
            "REJECTED",
            "Chemin invalide ou situé hors du dépôt.",
            {"source_path": source_path},
        )

    if not file_path.is_file():
        return _result(
            "UNVERIFIED",
            "Fichier de référence introuvable.",
            {"source_path": source_path},
        )

    actual_hash = calculate_file_sha256(file_path)

    expected_hash = str(expected.get("sha256", "")).lower()
    metadata_hash = str(metadata.get("sha256", "")).lower()

    expected_commit = str(expected.get("commit", ""))
    metadata_commit = str(metadata.get("commit", ""))

    expected_type = str(expected.get("source_type", ""))
    metadata_type = str(metadata.get("source_type", ""))

    expected_state = str(
        expected.get("repository_state", "")
    )
    metadata_state = str(
        metadata.get("repository_state", "")
    )

    checks = {
        "source_registered": True,
        "file_exists": True,
        "actual_sha256": actual_hash,
        "expected_sha256": expected_hash,
        "metadata_sha256": metadata_hash,
        "hash_matches_registry": actual_hash == expected_hash,
        "metadata_hash_matches_registry": metadata_hash == expected_hash,
        "commit_matches": metadata_commit == expected_commit,
        "source_type_matches": metadata_type == expected_type,
        "repository_state_matches": metadata_state == expected_state,
    }

    mismatches = [
        name
        for name, passed in [
            ("hash_matches_registry", checks["hash_matches_registry"]),
            (
                "metadata_hash_matches_registry",
                checks["metadata_hash_matches_registry"],
            ),
            ("commit_matches", checks["commit_matches"]),
            ("source_type_matches", checks["source_type_matches"]),
            (
                "repository_state_matches",
                checks["repository_state_matches"],
            ),
        ]
        if not passed
    ]

    if mismatches:
        return _result(
            "REJECTED",
            "Incohérence de provenance : " + ", ".join(mismatches),
            checks,
        )

    return _result(
        "VERIFIED",
        "Le fichier correspond à la référence approuvée.",
        checks,
    )


def verify_chunk_content(
    document: str,
    metadata: dict[str, Any],
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    Vérifie qu'un chunk YAML correspond exactement aux lignes
    déclarées dans le fichier de référence.

    Les numéros de lignes sont 1-indexés et inclusifs.
    """

    metadata = metadata or {}

    source_path = str(
        metadata.get("source_path", "")
    ).replace("\\", "/")

    source_type = metadata.get("source_type")

    if source_type != "repository_workflow":
        return _result(
            "UNVERIFIED",
            "Type documentaire non pris en charge par ce contrôle.",
            {"source_type": source_type},
        )

    try:
        start_line = int(metadata["start_line"])
        end_line = int(metadata["end_line"])
    except (KeyError, TypeError, ValueError):
        return _result(
            "UNVERIFIED",
            "Références de lignes absentes ou invalides.",
            {},
        )

    if start_line < 1 or end_line < start_line:
        return _result(
            "REJECTED",
            "Plage de lignes invalide.",
            {
                "start_line": start_line,
                "end_line": end_line,
            },
        )

    file_path = resolve_repository_file(
        source_path,
        repo_dir,
    )

    if file_path is None or not file_path.is_file():
        return _result(
            "UNVERIFIED",
            "Fichier de référence indisponible.",
            {"source_path": source_path},
        )

    source_lines = file_path.read_text(
        encoding="utf-8",
        errors="strict",
    ).splitlines()

    if end_line > len(source_lines):
        return _result(
            "REJECTED",
            "La plage déclarée dépasse la longueur du fichier.",
            {
                "start_line": start_line,
                "end_line": end_line,
                "file_lines": len(source_lines),
            },
        )

    expected_text = "\n".join(
        source_lines[start_line - 1:end_line]
    ).strip()

    stored_text = str(document or "")

    # Retirer uniquement le préfixe ajouté par l'ingestion.
    prefix = f"Source : {source_path}\n"

    if stored_text.startswith(prefix):
        stored_text = stored_text[len(prefix):]

    actual_text = stored_text.strip()

    matches = actual_text == expected_text

    checks = {
        "source_path": source_path,
        "start_line": start_line,
        "end_line": end_line,
        "expected_lines": end_line - start_line + 1,
        "actual_matches_reference": matches,
        "expected_preview": expected_text[:300],
        "actual_preview": actual_text[:300],
    }

    if not matches:
        return _result(
            "REJECTED",
            "Le contenu du chunk ne correspond pas aux lignes de référence.",
            checks,
        )

    return _result(
        "VERIFIED",
        "Le contenu correspond exactement aux lignes déclarées.",
        checks,
    )


def verify_document_provenance(
    document: str,
    metadata: dict[str, Any],
    repo_dir: str | Path | None = None,
    registry_path: str | Path | None = None,
) -> dict[str, Any]:
    """Combine les contrôles de provenance et de contenu."""

    file_check = verify_file_provenance(
        metadata=metadata,
        repo_dir=repo_dir,
        registry_path=registry_path,
    )

    chunk_check = verify_chunk_content(
        document=document,
        metadata=metadata,
        repo_dir=repo_dir,
    )

    statuses = {
        file_check["status"],
        chunk_check["status"],
    }

    if "REJECTED" in statuses:
        final_status = "REJECTED"
        reason = "Au moins un contrôle a détecté une incohérence."

    elif statuses == {"VERIFIED"}:
        final_status = "VERIFIED"
        reason = "Provenance et contenu vérifiés."

    else:
        final_status = "UNVERIFIED"
        reason = "Les preuves disponibles ne permettent pas une vérification complète."

    return {
        "status": final_status,
        "reason": reason,
        "file_provenance": file_check,
        "chunk_content": chunk_check,
    }
