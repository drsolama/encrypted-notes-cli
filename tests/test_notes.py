import io
import os
import stat
from types import SimpleNamespace

import pytest

from localnotes import cli
from localnotes.vault import MAX_NOTE, Vault, VaultError, locked, read, write

PASSPHRASE = "a local test phrase"
OTHER = "a different test phrase"


def test_authenticated_roundtrip_and_randomization():
    vault = Vault.new(PASSPHRASE)
    uid = vault.add("private subject", "Project idea 💡\n", ["private tag"])
    data = vault.encrypt()
    assert data != vault.encrypt()
    assert vault.salt != Vault.new(PASSPHRASE).salt
    for secret in (uid, PASSPHRASE, "private subject", "Project idea", "private tag"):
        assert secret.encode() not in data
    assert Vault.decrypt(data, PASSPHRASE).notes == vault.notes
    with pytest.raises(VaultError, match="Wrong password"):
        Vault.decrypt(data, OTHER)
    with pytest.raises(VaultError, match="damaged"):
        Vault.decrypt(data[:-1] + bytes([data[-1] ^ 1]), PASSPHRASE)
    with pytest.raises(VaultError, match="header"):
        Vault.decrypt(b"", PASSPHRASE)


def test_validation():
    with pytest.raises(VaultError):
        Vault.new("short")
    vault = Vault.new(PASSPHRASE)
    for title, body, tags in [
        ("", "", []),
        ("", "x" * (MAX_NOTE + 1), []),
        ("a\nb", "x", []),
        ("", "x", [""]),
    ]:
        with pytest.raises(VaultError):
            vault.add(title, body, tags)
    with pytest.raises(VaultError, match="not found"):
        vault.lookup("missing")
    assert not vault.notes


def test_atomic_write_interruption(tmp_path, monkeypatch):
    file = tmp_path / "store.enc"
    write(file, b"initial", create=True)
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        write(file, b"overwrite", create=True)

    def fail(*args):
        raise OSError("interrupted")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        write(file, b"new", create=False)
    assert read(file) == b"initial"
    assert list(tmp_path.iterdir()) == [file]


def test_busy_and_link_protection(tmp_path):
    file = tmp_path / "store.enc"
    with locked(file), pytest.raises(VaultError, match="busy"), locked(file):
        pytest.fail("acquired second lock")
    file.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(VaultError), locked(file):
        pytest.fail("followed symlink")
    with pytest.raises(VaultError):
        read(file)


@pytest.fixture()
def notebook(tmp_path, capsys, monkeypatch):
    def run(*args, store="notes.enc", passwords=(PASSPHRASE,), code=0):
        inputs = iter(passwords)
        monkeypatch.setattr(cli, "secret", lambda _: next(inputs))
        assert cli.main(["--store", str(tmp_path / store), *args]) == code
        captured = capsys.readouterr()
        assert PASSPHRASE not in captured.out + captured.err
        return captured.out

    run("init", passwords=(PASSPHRASE, PASSPHRASE))
    return run


def test_management(notebook, monkeypatch):
    uid = notebook(
        "add", "--title", "Test", "--tag", "work", passwords=(PASSPHRASE, "private words")
    ).strip()
    assert uid in notebook("list", "--tag", "work")
    assert not notebook("list", "--tag", "home")
    assert "private words" == notebook("show", uid[:10])
    assert not notebook("search", "words", "--titles-only")
    assert "Test" in notebook("search", "WORDS")
    notebook("rename", uid, "Idea")
    assert uid in notebook("search", "idea", "--titles-only")
    notebook("tag", uid, "--tag", "home")
    assert uid in notebook("list", "--tag", "home")
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"first\nsecond")))
    notebook("edit", uid, "--stdin")
    assert notebook("show", uid) == "first\nsecond"
    monkeypatch.setattr("builtins.input", lambda _: "no")
    assert "Cancelled" in notebook("delete", uid)
    notebook("delete", uid, "--yes")
    assert not notebook("list")
    notebook("show", uid, code=1)


def test_backup_restore_and_rotation(notebook, tmp_path):
    backup = tmp_path / "copy.enc"
    uid = notebook("add", passwords=(PASSPHRASE, "local text")).strip()
    notebook("backup", str(backup))
    notebook("backup", str(backup), code=1)
    notebook("restore", str(backup), code=1)
    notebook("restore", str(backup), store="other.enc")
    assert notebook("show", uid, store="other.enc") == "local text"
    notebook("passwd", passwords=(PASSPHRASE, OTHER, OTHER))
    notebook("verify", code=1)
    assert "Verified 1" in notebook("verify", passwords=(OTHER,))
    assert notebook("show", uid, passwords=(OTHER,)) == "local text"
    assert (tmp_path / "notes.enc").read_bytes() != backup.read_bytes()
    backup.write_bytes(b"damaged")
    notebook("restore", str(backup), store="new.enc", code=1)
    assert not (tmp_path / "new.enc").exists()


def test_refuse_wrong_password_and_reinitialization(notebook, tmp_path):
    file = tmp_path / "notes.enc"
    before = file.read_bytes()
    notebook("init", code=1)
    notebook("add", passwords=(OTHER,), code=1)
    notebook("passwd", passwords=(PASSPHRASE, PASSPHRASE, OTHER), code=1)
    assert file.read_bytes() == before


def test_hidden_input_refuses_insecure_fallback(monkeypatch):
    import warnings

    def fallback(prompt):
        warnings.warn("would echo", cli.getpass.GetPassWarning, stacklevel=2)

    monkeypatch.setattr(cli.getpass, "getpass", fallback)
    with pytest.raises(VaultError, match="hidden"):
        cli.secret("Password")
