# Database backups

## 2026-12-11, fresh continuity backup

- Source: Render free Postgres `phishscope-db` (`dpg-dc18siqfngtc73evnct0-a.oregon-postgres.render.com`, PostgreSQL 18.7, Oregon).
- Taken: 2026-12-11 09:48 EET.
- Tool: pg_dump 18.7 (PGDG client), custom format, `--no-owner --no-privileges`.
- Encrypted: gpg symmetric AES-256, S2K SHA-512.
- Stored in Google Drive (owner kazemsalah77@gmail.com):
  - `phishscope_db_2026-12-11.dump.gpg`, 3,551,408 bytes, sha256 `d83e3073a1be6f035b81bfa0b4c3dac05244b04405cb9a389a40e885baa450a8`
  - `phishscope_db_2026-12-11.MANIFEST.json`
  - `phishscope_db_2026-12-11.rowcounts.txt`
- Decrypted dump sha256: `86b8bb1adacf2a6b6c8c7050441b045fe5ada43f5e9cc4ec39822696417c3226`
- Passphrase: Kazem's vault, entry `PhishScope DB backup encryption key 2026-12-11 (PhishScope ops)`. It is never stored in this repo.
- Restore verified 2026-12-11: decrypted and restored into an isolated local PostgreSQL 18.7 cluster (unix socket only, no external listener). Schema identical to source: 20 tables, 171 columns, 39 indexes, 157 constraints. Row counts for all 18 public tables identical to source.
- No message content was read during the check; only schema shape and per-table row counts.

## 2026-12-01 backup

Lost. It was stored only in ephemeral sandbox storage and was cleared when that sandbox was rebuilt. The 2026-12-11 backup above replaces it.
