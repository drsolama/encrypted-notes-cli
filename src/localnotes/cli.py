"""Short-lived CLI sessions. Decrypted data never goes to an editor or temporary file."""

import argparse
import getpass
import os
import sys
import warnings
from pathlib import Path

from .vault import MAX_NOTE, Vault, VaultError, locked, now, read, write


def secret(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning as error:
            raise VaultError("A terminal with hidden input is required.") from error


def new_password() -> str:
    password = secret("New master passphrase: ")
    if password != secret("Confirm passphrase: "):
        raise VaultError("Passphrases do not match.")
    return password


def body(args) -> str:
    if args.stdin:
        return sys.stdin.buffer.read(MAX_NOTE + 1).decode("utf-8")
    return secret("Text (hidden, one line): ")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="notes", description="Manage a local encrypted notebook.")
    p.add_argument("--version", action="version", version="%(prog)s 0.2.0")
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    p.add_argument(
        "--store",
        type=Path,
        default=data / "encrypted-notes" / "notes.enc",
        help="path to the encrypted file",
    )
    subs = p.add_subparsers(dest="command", required=True)
    subs.add_parser("init", help="create a notebook")
    subs.add_parser("passwd", help="rotate the master passphrase and salt")
    subs.add_parser("verify", help="authenticate the notebook and every record")
    for cmd in ("backup", "restore"):
        sub = subs.add_parser(
            cmd,
            help="copy protected data to a new file"
            if cmd == "backup"
            else "restore a backup into a new store",
        )
        sub.add_argument("file", type=Path)
    for cmd in ("list", "search"):
        sub = subs.add_parser(
            cmd,
            help="print note metadata" if cmd == "list" else "search unlocked notes in memory",
        )
        sub.add_argument("--tag")
        if cmd == "search":
            sub.add_argument("query", nargs="?", help="omit for a private prompt")
            sub.add_argument("--titles-only", action="store_true")
    for cmd, help_text in (
        ("add", "write a new note"),
        ("show", "display a note in plaintext"),
        ("edit", "replace the body of a note"),
        ("rename", "set a title"),
        ("delete", "remove a note with confirmation"),
        ("tag", "replace all tags"),
    ):
        sub = subs.add_parser(cmd, help=help_text)
        if cmd != "add":
            sub.add_argument("id", help="full ID or unique prefix")
        if cmd in ("add", "edit"):
            sub.add_argument("--stdin", action="store_true", help="read UTF-8 body from stdin")
        if cmd in ("add", "tag"):
            sub.add_argument(
                "--tag", action="append", default=[], help="repeat for multiple tags"
            )
        if cmd == "add":
            group = sub.add_mutually_exclusive_group()
            group.add_argument("--title", default="")
            group.add_argument("--ask-title", action="store_true", help="use a hidden prompt")
        if cmd == "rename":
            sub.add_argument("title", nargs="?", help="omit for a private prompt")
        if cmd == "delete":
            sub.add_argument("--yes", action="store_true", help="skip confirmation")
    return p


def execute(args) -> None:
    path = args.store.expanduser().absolute()
    cmd = args.command
    with locked(path, create=cmd in ("init", "restore")):
        if cmd == "init":
            password = new_password()
            vault = Vault.new(password)
            write(path, vault.encrypt(), create=True, verify_with=password)
            print("Created. Keep a backup. Forgotten passphrases cannot be recovered.")
            return
        data = read(args.file.expanduser() if cmd == "restore" else path)
        password = secret("Master passphrase: ")
        vault = Vault.decrypt(data, password)
        if cmd == "verify":
            print(f"Verified {len(vault.notes)} note(s).")
            return
        if cmd in ("backup", "restore"):
            target = args.file.expanduser() if cmd == "backup" else path
            write(target, data, create=True, verify_with=password)
            print("Protected copy verified. Store it separately from your passphrase.")
            return
        if cmd in ("list", "search"):
            query = "" if cmd == "list" else args.query
            if query is None:
                query = secret("Search (hidden): ")
            for uid, note in vault.search(
                query, args.tag, not getattr(args, "titles_only", False)
            ):
                print(
                    f"{uid}  {note.updated}  {note.title or '(untitled)'}  {' '.join('#' + tag for tag in note.tags)}".rstrip()
                )
            return
        if cmd == "passwd":
            password = new_password()
            replacement = Vault.new(password)
            replacement.notes = vault.notes
            write(path, replacement.encrypt(), create=False, verify_with=password)
            print("Passphrase changed. Previous backups still require the old passphrase.")
            return
        if cmd == "add":
            title = secret("Title (hidden): ") if args.ask_title else args.title
            uid = vault.add(title, body(args), args.tag)
        else:
            uid = vault.lookup(args.id)
            note = vault.notes[uid]
            if cmd == "show":
                sys.stdout.write(note.body)
                if sys.stdout.isatty() and not note.body.endswith("\n"):
                    print()
                return
            if cmd == "delete":
                if not args.yes and input(f"Delete {uid}? Type yes: ") != "yes":
                    print("Cancelled.")
                    return
                del vault.notes[uid]
            elif cmd == "rename":
                note.title = (
                    args.title if args.title is not None else secret("New title: ")
                ).strip()
            elif cmd == "edit":
                note.body = body(args)
            elif cmd == "tag":
                note.tags = list(dict.fromkeys(args.tag))
            note.updated = now()
        write(path, vault.encrypt(), create=False)
        print(uid)


def main(argv: list[str] | None = None) -> int:
    try:
        execute(parser().parse_args(argv))
    except (OSError, VaultError) as error:
        print(f"notes: {error}", file=sys.stderr)
        return 1
    except UnicodeError:
        print("notes: expected UTF-8 text.", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("Cancelled.", file=sys.stderr)
        return 130
    return 0
