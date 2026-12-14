# Encrypted Notes CLI

A local command-line application for creating and reading encrypted text notes. It keeps note contents encrypted on disk and provides a small set of commands for managing the collection offline.

## Product goals

- Make private notes convenient to create, retrieve, and back up.
- Use established cryptographic libraries and safe defaults.
- Avoid leaking passwords or decrypted note contents through prompts, logs, or temporary files.

## Version roadmap

### Version 0.1 — Encrypted note store

- Initialize a local note store with a master password.
- Add, list, view, rename, and delete notes using stable IDs and optional titles.
- Encrypt each note with authenticated encryption from a reputable library.
- Derive keys from the master password with a password-based key derivation function and unique salt.
- Prompt for the master password without echoing it to the terminal.
- Show clear errors for a wrong password, damaged store, or missing note.

### Version 0.2 — Search and backup

- Search note titles and, after explicit unlock, note contents without writing plaintext indexes to disk.
- Add tags and creation/update timestamps.
- Export an encrypted backup and verify that it can be read before reporting success.
- Explain that forgotten passwords cannot be recovered and backups must be protected.
- Add configurable locking after inactivity for long-running sessions.

### Version 1.0 — Everyday usability

- Add a command to change the master password by safely re-encrypting the store.
- Add import/export workflows with clear warnings and secure handling of temporary data.
- Add recovery checks for interrupted writes and a safe store migration format.
- Provide shell completion and concise examples for common workflows.
- Document encryption format, backup procedures, and known limitations.

### Version 2.0 — Optional integrations

- Explore OS keychain integration to unlock the store more conveniently.
- Add optional encrypted sync only if conflict handling and key ownership are well defined.
- Support attachments with size limits and encryption under the same store security model.

## Example commands

```text
notes init
notes add --title "Project idea"
notes list --tag work
notes search "deployment"
notes show <note-id>
notes backup ./notes-backup.enc
```

## Security boundaries

The first version should work offline and keep data on the user's machine. It cannot protect notes from malware running with the same account privileges or from a compromised device. Never implement a custom cipher, log secrets, or claim that forgotten passwords can be recovered.
