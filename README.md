# Secure Classroom Voting System — MATH319

## Run locally
1. Install Python 3.10+ and open a terminal in this folder.
2. `python -m pip install -r requirements.txt`
3. `python seed_demo.py` (creates 8 demonstration accounts: student1 / DemoPass1! ... student8 / DemoPass8!)
4. Set admin password:
   - Windows PowerShell: `$env:VOTING_ADMIN_PASSWORD='ChooseAStrongPassword'`
   - macOS/Linux: `export VOTING_ADMIN_PASSWORD='ChooseAStrongPassword'`
5. `streamlit run app.py`
6. Test with one student account; copy the issued token; cast a vote.
7. To see results, change the deadline to a future test time and wait for it to pass, or run the automated tests. For example set `VOTING_DEADLINE=2026-12-05T23:59:00+03:00` before launching.

## Tests
`python -m unittest discover -s tests -v` (13 tests)

## Architecture
- `students.sqlite3`: username, salted PBKDF2 password hash, token-issued flag. No votes.
- `ballots.sqlite3`: token hashes and their used flags in `tokens`, encrypted ballots only in `votes` (nonce and ciphertext). No student identity or token hashes in the `votes` table.
- `core.py`: registration, authentication, random tokens, SHA-256 validation, AES-256-GCM encryption, transactional single-use voting, deadline checks, post-close results.
- `app.py`: Streamlit interface and password-protected admin panel.
- `seed_demo.py`: demonstration accounts.

## Security and privacy notes
- AES-256-GCM uses a fresh 96-bit nonce per ballot. Key is stored separately in `.aes_key` with restrictive local permissions where supported, or supplied via `VOTING_AES_KEY` (base64-encoded 32 bytes). Never commit the key; losing it makes ballots unreadable.
- One vote and token consumption are committed in the **same SQLite `BEGIN IMMEDIATE` transaction**, blocking simultaneous reuse.
- Students receive a token once. The token itself is shown only once; its SHA-256 digest is stored in a token registry. Token hashes are **not** stored alongside ballots.
- This is a **classroom prototype**, not a production election system. Operators may correlate timing, IP/session logs, and token issuance; device compromise, stolen tokens, database deletion, or key theft are outside this prototype's protections. Authentication and token issuance span two SQLite databases and are not one crash-atomic transaction; a crash during issuance may leave an unclaimed token digest in the registry. This limitation is documented rather than presented as solved. Production systems require stronger audit controls and deployment hardening.
- Configure HTTPS and secrets management for any real deployment. Demo credentials are not secure.

## Additional verification
- Invalid candidate names are rejected before storage.
- AES-GCM authentication detects modified ciphertext; the tampering test expects decryption to fail.
- Tie handling: when two or more candidates share the highest count, all are returned and shown as a tie.
- No votes: an empty ballot box returns zero counts and no winner.
