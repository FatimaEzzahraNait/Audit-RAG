"""Parsing déterministe des documents structurés pour AuditRAG.

Le parseur YAML utilise BaseLoader afin que la clé GitHub Actions `on`
reste une chaîne (et ne soit pas convertie en booléen par YAML 1.1).
Aucun contenu de workflow n'est exécuté.
"""

from __future__ import annotations

import json
from typing import Any

import yaml
from yaml.nodes import MappingNode


def parse_yaml(text: str) -> Any:
    """Parse du YAML sans résolution implicite des booléens/nombres."""
    return yaml.load(text, Loader=yaml.BaseLoader)


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _format_value(value: Any, max_chars: int = 1200) -> str:
    rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
    if len(rendered) > max_chars:
        rendered = rendered[:max_chars] + "… [valeur tronquée]"
    return rendered


def describe_github_workflow(text: str) -> str:
    """Produit un inventaire déterministe des déclencheurs, jobs et steps."""
    data = parse_yaml(text)
    if not isinstance(data, dict):
        raise ValueError("Le YAML du workflow ne contient pas un objet racine.")

    lines: list[str] = ["EXTRACTION STRUCTURELLE — GitHub Actions"]
    lines.append(f"Nom du workflow : {data.get('name', '(non déclaré)')}")

    triggers = data.get("on", data.get(True, "(clé on absente ou YAML atypique)"))
    lines.append("Déclencheurs (on) :")
    lines.append(_format_value(triggers, 2500))

    if "permissions" in data:
        lines.append("Permissions globales :")
        lines.append(_format_value(data["permissions"]))

    if "env" in data:
        lines.append("Variables globales env :")
        lines.append(_format_value(data["env"]))

    jobs = data.get("jobs", {})
    if not isinstance(jobs, dict):
        lines.append("Aucun mapping jobs exploitable n'a été trouvé.")
        return "\n".join(lines)

    lines.append(f"Nombre de jobs déclarés : {len(jobs)}")
    lines.append("Jobs et étapes :")

    for job_id, job in jobs.items():
        lines.append(f"\nJOB ID : {job_id}")
        if not isinstance(job, dict):
            lines.append(f"Définition du job : {_format_value(job)}")
            continue

        for key in ("name", "runs-on", "needs", "if", "permissions", "environment", "timeout-minutes", "strategy"):
            if key in job:
                lines.append(f"{key} : {_format_value(job[key], 1800)}")

        steps = job.get("steps", [])
        if not isinstance(steps, list):
            lines.append("steps : format non conforme à une liste.")
            continue

        lines.append(f"Nombre de steps : {len(steps)}")
        for index, step in enumerate(steps, start=1):
            lines.append(f"  STEP {index} :")
            if not isinstance(step, dict):
                lines.append(f"    Définition : {_format_value(step)}")
                continue
            for key in ("name", "id", "if", "uses", "run", "shell", "with", "timeout-minutes", "continue-on-error"):
                if key in step:
                    lines.append(f"    {key} : {_format_value(step[key], 2200)}")

    return "\n".join(lines)


def describe_json_document(text: str) -> str:
    """Produit un résumé déterministe d'un fichier JSON de type package.json."""
    data = json.loads(text)
    if not isinstance(data, dict):
        return "JSON valide, mais la racine n'est pas un objet."

    summary: dict[str, Any] = {}
    for key in (
        "name", "version", "private", "description", "type",
        "packageManager", "engines", "scripts", "workspaces",
    ):
        if key in data:
            summary[key] = data[key]

    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        value = data.get(key)
        if isinstance(value, dict):
            summary[f"{key}_count"] = len(value)
            summary[key] = value

    return "EXTRACTION STRUCTURELLE — JSON\n" + _format_value(summary, 12000)


def yaml_job_line_ranges(text: str) -> list[dict[str, Any]]:
    """Retourne les plages de lignes des jobs YAML à partir des positions parser.

    Les lignes sont 1-indexées et les bornes de fin sont inclusives.
    Une plage d'en-tête contenant name/on/env est également retournée.
    """
    root = yaml.compose(text, Loader=yaml.BaseLoader)
    source_lines = text.splitlines()
    if not isinstance(root, MappingNode):
        return []

    jobs_node = None
    jobs_key_line = 0
    for key_node, value_node in root.value:
        if getattr(key_node, "value", None) == "jobs":
            jobs_node = value_node
            jobs_key_line = max(0, key_node.start_mark.line)
            break

    if not isinstance(jobs_node, MappingNode):
        return []

    ranges: list[dict[str, Any]] = []
    if jobs_key_line > 0:
        header_text = "\n".join(source_lines[:jobs_key_line + 1]).strip()
        if header_text:
            ranges.append({
                "name": "workflow-header",
                "start_line": 1,
                "end_line": jobs_key_line + 1,
                "text": header_text,
            })

    for key_node, value_node in jobs_node.value:
        start0 = max(0, key_node.start_mark.line)
        end0 = max(start0 + 1, value_node.end_mark.line)
        end0 = min(len(source_lines), end0)
        block = "\n".join(source_lines[start0:end0]).strip()
        if block:
            ranges.append({
                "name": str(key_node.value),
                "start_line": start0 + 1,
                "end_line": end0,
                "text": block,
            })
    return ranges
