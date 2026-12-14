"""Versioned, authenticated notebook snapshots for a local POSIX filesystem."""

import base64
import binascii
import fcntl
import json
import os
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MAGIC = b"LOCALNOTES\x01"
SALT = 16
NONCE = 12
MAX_STORE = 32 * 1024 * 1024
MAX_NOTE = 1024 * 1024


class VaultError(Exception):
    """Report a recoverable error without including decrypted values."""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def derive(password: str, salt: bytes) -> AESGCM:
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    return AESGCM(kdf.derive(password.encode("utf-8")))


def seal(key: AESGCM, value: object, context: bytes) -> bytes:
    nonce = os.urandom(NONCE)
    plaintext = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    return nonce + key.encrypt(nonce, plaintext, context)


def unseal(key: AESGCM, record: bytes, context: bytes):
    if len(record) < NONCE + 16:
        raise VaultError("Truncated notebook record. Check your backup.")
    return json.loads(key.decrypt(record[:NONCE], record[NONCE:], context))


@dataclass
class Note:
    title: str
    body: str
    tags: list[str]
    created: str
    updated: str

    def validate(self) -> None:
        if not all(
            isinstance(s, str) for s in (self.title, self.body, self.created, self.updated)
        ):
            raise VaultError("Invalid note format.")
        if not self.body or len(self.body.encode()) > MAX_NOTE:
            raise VaultError("Enter between 1 byte and 1 MiB of text.")
        if len(self.title) > 200 or not all(c.isprintable() for c in self.title):
            raise VaultError("Use a single-line title of at most 200 characters.")
        if (
            not isinstance(self.tags, list)
            or len(self.tags) > 32
            or not all(
                isinstance(tag, str) and tag.strip() and tag.isprintable() and len(tag) <= 64
                for tag in self.tags
            )
        ):
            raise VaultError("Use up to 32 short, non-empty tags.")


@dataclass
class Vault:
    salt: bytes
    key: AESGCM
    notes: dict[str, Note]

    @classmethod
    def new(cls, password: str) -> "Vault":
        if len(password) < 12:
            raise VaultError("Use a passphrase of at least 12 characters.")
        salt = os.urandom(SALT)
        return cls(salt, derive(password, salt), {})

    @classmethod
    def decrypt(cls, data: bytes, password: str) -> "Vault":
        if not data.startswith(MAGIC) or len(data) < len(MAGIC) + SALT + NONCE + 16:
            raise VaultError("Unknown format or damaged notebook header.")
        header = data[: len(MAGIC) + SALT]
        salt = header[len(MAGIC) :]
        key = derive(password, salt)
        notes = {}
        try:
            records = unseal(key, data[len(header) :], header)
            if not isinstance(records, dict):
                raise TypeError
            for uid, record in records.items():
                if str(uuid.UUID(uid)) != uid:
                    raise ValueError
                contents = unseal(
                    key, base64.b64decode(record, validate=True), header + uid.encode()
                )
                note = Note(**contents)
                note.validate()
                notes[uid] = note
        except InvalidTag as error:
            raise VaultError(
                "Wrong password or damaged notebook. No changes were made."
            ) from error
        except (ValueError, TypeError, binascii.Error, RecursionError) as error:
            raise VaultError("Cannot read the notebook. Check your backup.") from error
        return cls(salt, key, notes)

    def encrypt(self) -> bytes:
        header = MAGIC + self.salt
        records = {}
        for uid, note in self.notes.items():
            note.validate()
            sealed = seal(self.key, asdict(note), header + uid.encode())
            records[uid] = base64.b64encode(sealed).decode("ascii")
        data = header + seal(self.key, records, header)
        if len(data) > MAX_STORE:
            raise VaultError("Notebook exceeds the 32 MiB limit. No changes were made.")
        return data

    def add(self, title: str, body: str, tags: list[str]) -> str:
        stamp = now()
        note = Note(title.strip(), body, list(dict.fromkeys(tags)), stamp, stamp)
        note.validate()
        uid = str(uuid.uuid4())
        self.notes[uid] = note
        return uid

    def lookup(self, prefix: str) -> str:
        matches = [uid for uid in self.notes if prefix and uid.startswith(prefix)]
        if len(matches) != 1:
            raise VaultError(
                "Ambiguous ID. Use a longer prefix." if matches else "Note not found."
            )
        return matches[0]

    def search(self, query: str = "", tag: str | None = None, contents: bool = True):
        for uid, note in sorted(
            self.notes.items(), key=lambda item: item[1].updated, reverse=True
        ):
            if tag and tag not in note.tags:
                continue
            if query.casefold() in note.title.casefold() or (
                contents and query.casefold() in note.body.casefold()
            ):
                yield uid, note


def read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise VaultError(
            "Expected an existing regular notebook file. Run 'notes init' to create one."
        )
    with path.open("rb") as file:
        data = file.read(MAX_STORE + 1)
    if len(data) > MAX_STORE:
        raise VaultError("Notebook exceeds the 32 MiB limit.")
    return data


@contextmanager
def locked(path: Path, create: bool = False):
    if create:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    elif not path.parent.is_dir():
        raise VaultError("No notebook directory. Run 'notes init' first.")
    lock_path = path.with_name(f".{path.name}.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise VaultError("Notebook busy. Finish the other command first.") from error
        if path.is_symlink() or (create and path.exists()):
            raise VaultError("Refusing to overwrite an existing file or follow a symlink.")
        yield


def write(path: Path, data: bytes, *, create: bool, verify_with: str | None = None) -> None:
    """Only ciphertext reaches the temporary file. Link new files without replacing a target."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix=".notes-")
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if verify_with is not None:
            checked = read(tmp)
            if checked != data:
                raise VaultError("Verification failed. No changes were made.")
            Vault.decrypt(checked, verify_with)
        if create:
            os.link(tmp, path)
        else:
            os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        tmp.unlink(missing_ok=True)
