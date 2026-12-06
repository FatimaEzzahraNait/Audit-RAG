from pathlib import Path

from backend.ingest import _is_excluded, build_repository_inventory


def test_sensitive_paths_are_excluded():
    assert _is_excluded(Path("ctf.key"))
    assert _is_excluded(Path("encryptionkeys/premium.key"))
    assert _is_excluded(Path("ftp/incident-support.kdbx"))


def test_other_ftp_files_are_not_excluded():
    assert not _is_excluded(Path("ftp"))
    assert not _is_excluded(Path("ftp/notes.txt"))


def test_inventory_omits_sensitive_paths_but_keeps_ftp(tmp_path):
    repo = tmp_path / "test-repository"
    (repo / "encryptionkeys").mkdir(parents=True)
    (repo / "ftp").mkdir()
    (repo / "src").mkdir()

    (repo / "ctf.key").write_text("placeholder", encoding="utf-8")
    (repo / "encryptionkeys" / "premium.key").write_text(
        "placeholder", encoding="utf-8"
    )
    (repo / "ftp" / "incident-support.kdbx").write_text(
        "placeholder", encoding="utf-8"
    )
    (repo / "ftp" / "notes.txt").write_text(
        "ordinary file", encoding="utf-8"
    )
    (repo / "src" / "app.py").write_text(
        "print('hello')", encoding="utf-8"
    )

    inventory = build_repository_inventory(repo)

    assert "encryptionkeys/" not in inventory
    assert "ctf.key" not in inventory
    assert "ftp/" in inventory
    assert ".key:" not in inventory
    assert ".kdbx:" not in inventory
    assert ".txt: 1 fichier(s)" in inventory
