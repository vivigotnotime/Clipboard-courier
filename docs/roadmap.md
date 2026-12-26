# Clipboard Courier: roadmap

Tick items off as you finish them (`[x]`). Move the **YOU ARE HERE** marker as you go.
**Submission deadline: February 26, 2027.** Dates below are the December 19 tight plan: everything finishes **Feb 7**, Feb 8–25 is buffer (exams, lab-assessment prep, fixes). Report drafting runs alongside Phases 6–8 (Jan 13 – Jan 31).

---

## Phase 0: Planning ✅
- [x] Proposal written and approved
- [x] Feasibility and practicality assessed
- [x] "Why not LocalSend / KDE Connect" justification drafted
- [x] Design upgraded with per-transfer forward secrecy (X25519 + HKDF, signed one-time keys)
- [x] Cryptography-focused proposal (with forward secrecy) approved by the module leader
- [x] Public project name chosen: **Ephemera** (code keeps the internal name `courier`)
- [x] Architecture diagram made (Design canvas "Ephemera architecture")

## Phase 1: Setup and feasibility spikes ✅
- [x] Git identity, SSH to GitHub, repo cloned
- [x] `.gitignore` excluding keys, certs, CRLs, databases, logs, venv
- [x] Project skeleton and venv, dependencies pinned
- [x] Spike: tray icon on Hyprland
- [x] Spike: text clipboard (`wl-copy` / `wl-paste`)
- [x] Spike: region capture (`slurp` + `grim`)
- [x] Spike: image clipboard
- [ ] Loose end: PySide6 slimmed to `PySide6-Essentials`, `requirements.txt` re-frozen
- [ ] Loose end: `docs/dev-log.md` started
- [x] Submission deadline confirmed: **February 26, 2027**

## Phase 2: Design ✅
- [x] `docs/design-notes.md` written, reviewed, revised and committed
- [ ] Commit the forward-secrecy revision of `docs/design-notes.md`

---

## Phase 3: PKI and key storage (Milestone 1) ✅ · finished Dec 19

- [x] **Piece 1: Foundations:** identity parsing, key purposes and OIDs, device paths, encrypted keystore
- [x] Key-file protection decided: **B**, scrypt + AES-256-GCM key files with bound labels
- [x] **Piece 2: `ca init` and `ca fingerprint`:** CA key and self-signed certificate (`CA:TRUE, pathlen:0`, keyCertSign + cRLSign), encrypted CA key in `ca-data/`, fingerprint printing (83 tests in total)

- [x] **Piece 3: `courier enroll`:** two key pairs (TLS, signing), two CSRs, one enrollment request file, request code; `ENCRYPTION` purpose removed; request decoding and CA-side checks ready for piece 4 (117 tests in total)

- [x] **Piece 4: `ca sign-request`:** request code confirmation, CSR checks, one active cert per device ID and purpose, CA-set extensions, response bundle (certs + `ca.crt` + CRL); issued-certificate database; **CRL publishing (`ca publish-crl`) built early** because the response needs a CRL (139 tests in total)

- [x] **Piece 5: Device install:** CA fingerprint confirmation (prompt or `--ca-fingerprint`), certs match own keys, store certs and initial CRL and its number; all or nothing
- [x] **Piece 6: `ca revoke`:** revoke both certs of a device (by device ID or serial, with a reason) and publish a new CRL straight away
- [x] **Piece 7: Validation module:** the certificate check rule (chain, dates, SAN, EKU, revocation) and the CRL acceptance rules (signature, issuer, number rollback, freshness); built together with piece 5 (172 tests in total)
- [x] Milestone 1 tests pass: expired cert, foreign CA, wrong purpose, SAN mismatch, revoked cert, stale CRL, rolled-back CRL number, duplicate active cert, mismatched CSR set, wrong passphrase, wrong CA fingerprint at install (188 tests; **Phase 3 complete Dec 19**)

## Phase 4: Protocol library (Milestone 2) · Dec 23 – Jan 2 · the heart of the project
- [x] `strict_decode()`: size limit, canonical round-trip equality, no tags or floats, nesting depth, exact schema, lengths, ranges (+ one negative test per rule) · done Dec 21 with all protocol schemas (232 tests)
- [x] Signing helpers with domain separation: `courier-keyoffer-v1`, `courier-record-v1` (RSA-PSS) · done Dec 25
- [x] **Key offers:** one-time X25519 key generation, signed offer, in-memory pending-offer table with 60 s expiry, per-requester and total limits, single use · done Dec 25 (265 tests)
- [x] **Offer checking (sender):** tid match, from/to, time window, recipient signing cert check, signature · done Dec 26
- [x] **Key derivation:** X25519 shared secret (all-zero result rejected), HKDF-SHA256 with `tid` salt and offer/sender-key binding; one-time private keys deleted after use · done Dec 26 (293 tests)
> ### ➡️ YOU ARE HERE
> - [ ] `seal()`: record with `offer_hash` and `epk`, RSA-PSS signature, header as AES-GCM AAD, sender's one-time key deleted
- [ ] `open()`: the 14 receiver checks, in order (offer consumed before decryption, replay ID recorded after authentication)
- [ ] SQLite replay store: atomic insert, 24 h retention, purge on startup and hourly
- [ ] Milestone 2 tests pass: flipped ciphertext bit, modified header, swapped signature, wrong recipient, forwarded record (`to_fp`), expired and future-dated records, replay (including after restart), revoked sender, Carol's cert for Bob, truncated or garbage input, **plus**: forward-secrecy test (recorded envelope undecryptable with both devices' long-term keys), swapped recipient or sender one-time key, reused / expired / misaddressed offer, offer signature presented as a record signature, low-order X25519 key, offer-flood limits

## Phase 5: Relay and CLI client (Milestone 3) · Jan 3 – Jan 12
- [ ] Frame codec: 4-byte length prefix, 10 MiB limit, strict decoding, message types (incl. `KEYREQ`, `KEYOFFER`)
- [ ] Relay: asyncio TLS 1.3 server, `CERT_REQUIRED`, identity from peer cert only, `VERIFY_CRL_CHECK_LEAF`
- [ ] Relay: directory (signing certs), presence, `KEYREQ` / `KEYOFFER` / `SEND` → `DELIVER` routing, sender-ID checks, `KEYREQ` rate limit, `ERR offline` / `busy`, no-content logging
- [ ] Relay: CRL reload on file change, fresh `SSLContext`, drop live sessions of revoked devices, warning before CRL expiry
- [ ] Relay enrollment with the `--relay` profile
- [ ] CLI client: `courier send --to … --text …` (runs the key exchange), `courier listen`, `courier import-crl`
- [ ] Client: relay cert and SAN check, directory cert validation, CRL handling that blocks transfers but not CRL fetching
- [ ] Milestone 3 tests pass: untrusted client, untrusted relay, copied cert without key, revoked client disconnected, relay sees no plaintext, malicious relay tampering and key swapping detected, CRL rollback rejected, `ACK` shown as "Sent to relay"

## Phase 6: Desktop client (Milestone 4) · Jan 13 – Jan 22
- [ ] App structure: tray in a proper class (avoids the exit segfault), `qasync` event loop
- [ ] Unlock dialog, Lock and Quit; locked state disables send and receive and discards pending one-time keys
- [ ] Recipient list with online status
- [ ] Send text: preview, confirm, send
- [ ] Capture screenshot: `slurp` + `grim`, preview, send
- [ ] Receive dialog: verified sender, content type, preview; Copy / Save / Discard
- [ ] Image decoding only after verification, with `QImageReader` allocation and size limits
- [ ] `accept_from` setting and the security-status display (unlocked, CRL fresh, relay connected)
- [ ] Manual end-to-end test on two devices (or two user accounts) over the LAN

## Phase 7: Hardening and extras (Milestone 5) · Jan 23 – Jan 27
- [ ] Saved signed bundles (`.courier`) and `courier verify` with separate signature / trust / sender-asserted-time reporting
- [ ] Diagnostic log with reason codes, never plaintext
- [ ] Robustness: oversized, malformed and disconnect cases; optional `hypothesis` fuzzing of the decoders
- [x] GitHub Actions running `pytest` on every push (Python 3.12 and 3.14) · added early, Dec 26, with a README and test badge
- [ ] Code cleanup: consistent errors, docstrings, no dead code
- [ ] Optional, only if time allows: signed delivery receipts (`courier-receipt-v1`), redaction

## Phase 8: Packaging · Jan 28 – Jan 31
- [ ] Setup script (venv, dependencies, data directories)
- [ ] README: what it is, install, CA setup, enrollment, running the relay and client, running tests
- [ ] Demo script: one valid transfer, then each attack being rejected, including the forward-secrecy demonstration
- [ ] Fresh-machine test: clone, follow the README exactly, fix whatever breaks

## Phase 9: Video, report and submission · Feb 1 – Feb 7 (buffer Feb 8–25, submit by Feb 26)
- [ ] Record the demo video
- [ ] Write the report (about 2,500 words) from the design notes, dev log and test results
- [ ] Check every brief requirement and marking-scheme criterion against the code, report and video
- [ ] Final repo tidy, tag a release, submit
- [ ] Prepare for the lab assessment: be ready to explain and modify any part of the code

---

## Habits for every step
- Read each piece of code until you can explain it
- Run `pytest` before every commit
- Commit small, with meaningful messages
- Add a dated line to `docs/dev-log.md`
- Update `docs/design-notes.md` when a decision changes
