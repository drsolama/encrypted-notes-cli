# Encrypted Notes CLI

An offline notebook for macOS and Linux. Each command unlocks a local file for one operation. There is no daemon, account or network service.

## Quick start

Use Python 3.11+ and [uv](https://docs.astral.sh/uv/). In this checkout run `uv tool install .` to install `notes` on your PATH, or use `uv sync --locked --no-editable` and prefix each command below with `uv run --locked --no-editable`.

```sh
notes init
notes add --ask-title --tag work
notes list --tag work
notes search
notes verify
notes backup ./notebook-backup.enc
```

Choose a long, unique passphrase of at least 12 characters. Passwords and one-line bodies use hidden terminal input. Use `notes add --stdin` for multiline UTF-8 data piped from a trusted source. The passphrase still requires a terminal. Arguments such as `--title`, tags and search terms may appear in shell history. Omit the query or use `--ask-title` for private prompts.

Use an ID or a unique prefix from `notes list` for these operations.

```sh
notes show ID
notes rename ID
notes edit ID
notes tag ID --tag work --tag draft
notes delete ID
notes passwd
```

`show` intentionally sends plaintext to standard output. Listing and searching display decrypted metadata. Consider terminal scrollback and output redirection.

## Storage and recovery

The default path is `$XDG_DATA_HOME/encrypted-notes/notes.enc`, falling back to `~/.local/share/encrypted-notes/notes.enc`. Specify `--store PATH` before a command to use another file. Keep the notebook in a private local directory that supports POSIX locking and hard links.

```sh
notes --store ./restored.enc restore ./notebook-backup.enc
notes --store ./restored.enc verify
notes --store ./restored.enc list
```

Backups are verified encrypted copies and require the passphrase in effect when they were created. Restores require an unused destination. A passphrase change rotates the salt and rewrites every note, leaving old copies unchanged. **Lost passphrases cannot be recovered.** Keep a tested backup in a separate location. If verification fails, preserve the original file and check another copy.

## Format and limits

- Version 1 has a public magic string, version byte and random 16-byte salt. [Argon2id](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#argon2id) derives a 256-bit key with 64 MiB of memory, three passes and four lanes.
- Every note is a UTF-8 JSON record sealed with [AES-GCM](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM) using a fresh random 12-byte nonce and the header plus ID as associated data. An authenticated outer envelope covers the entire ID-to-record mapping. The header authenticates as associated data.
- Writes take an advisory lock, sync a private ciphertext file and atomically replace the store. Backup verification decrypts the staged file before linking it into place. A crash may leave an encrypted temporary file. The lock file stores no secrets.
- The notebook is loaded in memory and rewritten on changes. Limits are 1 MiB per body and 32 MiB for the sealed file. File size and activity times are visible. An attacker may roll back a whole file. Memory, a compromised device and other processes with your privileges are outside the protection boundary. This project has not undergone an independent security audit.

## Development

Run `uv run --locked --no-editable pytest`, `uv run --locked --no-editable ruff check .`, `uv run --locked --no-editable ruff format --check .` and `uv build`. The tests use temporary stores.

[Roadmap](ROADMAP.md) · [MIT license](LICENSE)
