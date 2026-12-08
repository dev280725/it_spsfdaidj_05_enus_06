# Course 5, Demo 1 — Legacy Cryptographic Module Assessment
Topic ID: `it_spsfdaidj_05_enus_06` · Course: Cryptography, Secrets, and Sensitive Data with AI · Security focus: **Cryptographic Failures (A04:2025)**

## Purpose
A small, local training application built around one legacy data-storage module that protects customer records with an **MD5 checksum** and an **unauthenticated cipher mode (AES-256-CTR)**, and that uses a **hard-coded, reused nonce**. The narrator asks the assistant to assess the module, verifies the findings, adds the one it may have missed (the nonce), directs modernization, then proves the result. This is the `c05-start` state from the fixture specification.

## Fictional-data notice
All names, keys and values are fictional training data. `DEMO-ONLY-NOT-A-REAL-KEY-32-BYTE` is a made-up key. No real credentials, customers or payment data exist anywhere in this project.

## Mock login details
| Username | Password |
|---|---|
| `demo_customer_1` | `demo-pass-1` |
| `demo_customer_2` | `demo-pass-2` |

Mock in-memory accounts only. Not real authentication.

## Prerequisites
- **Python 3.10 or later.** Standard library only: **no `pip install`**.
- A web browser with internet access (loads **React 18.3.1** and **ReactDOM 18.3.1** from cdnjs.cloudflare.com).
- Node.js is **not** required. There is no build step.

## Run
```
cd course5-demo1/backend
python app.py              (Windows alternative: py app.py)
```
Open **http://127.0.0.1:8002** and sign in. Backend start command: `python app.py`. Frontend start command: none (the backend serves the React UI).

## Where the code is (for the editor portion)
| File | Role |
|---|---|
| `backend/storage_module.py` | **The module under review.** Opens in the legacy state. `store_record` creates the MD5 checksum and encrypts with AES-256-CTR; `NONCE` is the reused nonce. The assistant edits this file. |
| `backend/reference/legacy_storage.py` | Frozen copy of the legacy module. Used by **Compare**. Copy it over `storage_module.py` to reset. |
| `backend/reference/modernized_storage.py` | Prepared modernized version (AES-256-GCM, fresh nonce per record). Fallback if you do not want to apply the assistant's change live. |
| `backend/crypto_helper.py` | Training-only AES helper (pure Python) so the demo needs no installs. **Not under review.** `python crypto_helper.py` self-tests it against published test vectors. |
| `backend/demo_data.py` | Fictional demo key and the two fixed records. |
| `demo1_assess_prompt.txt` | Assessment request for the assistant. |
| `demo1_modernize_prompt.txt` | Focused modernization request. |

The server reloads `storage_module.py` on every click, so edits take effect without a restart.

## Demo run order
1. Start the server, open the URL, sign in. Open `storage_module.py` in the editor and trace the flow: `store_record` → MD5 checksum → AES-256-CTR → stored record; `load_record` reverses it.
2. Click **Store Records**. Point at `"checksum"` (a 32-character MD5 value) in Stored Data and at the matching line in the editor. **Ask learners:** what is the concern in the hashing step?
3. Show `MODE = "AES-256-CTR"`. **Ask learners to predict** what happens if someone alters the stored data.
4. Click **Simulate Tampering**, then **Load Records**. Record REC-1001 is **ACCEPTED** and now reads `status=PAID`. The mode provides no authentication, and the unkeyed checksum was simply recomputed.
5. In the editor, trace `NONCE` from where it is defined, through `store_record`, into the stored record, and across every call. **Pause for learners** to name nonce risks. Do not click Recheck Nonce Practices yet.
6. Give the assistant `demo1_assess_prompt.txt`. Note its findings (expected: MD5 hashing and unauthenticated cipher use) and label them **Cryptographic Failures (A04:2025)** in your narration.
7. **Ask the audience** whether the assessment captured every issue. Click **Recheck Nonce Practices**: same nonce for both records **YES**, ciphertext XOR equals plaintext XOR **YES**.
   - If the assistant missed the nonce, add it as a third finding and explain how it changes the decision: swapping the hash alone is not enough.
   - If the assistant already reported it, confirm that all findings were identified; the recheck then serves as evidence.
8. Apply the practical selection decisions: AES-256-GCM, a fresh random nonce per record, drop the MD5 checksum (the tag provides integrity).
9. Give the assistant `demo1_modernize_prompt.txt`. Review the change, then apply it to `storage_module.py`. (Fallback: copy `reference/modernized_storage.py` over it.)
10. Click **Reset Demo**, **Store Records**, **Simulate Tampering**, **Load Records**: REC-1001 is now **REJECTED**. Click **Recheck Nonce Practices**: both **NO**.
11. Click **Compare Legacy and Current Module**: the current module passes every check.

## Expected results
| Action | Legacy module | Modernized module |
|---|---|---|
| Store Records | Record has `checksum` (MD5) and `nonce` `6c65676163792d6e6f6e63652d303031` for both records | No `checksum`; a different random `nonce` per record; `cipher` is `AES-256-GCM` |
| Simulate Tampering → Load Records | REC-1001 **ACCEPTED**, text `...status=PAID`, matches original **NO** | REC-1001 **REJECTED** (record failed authentication); REC-1002 accepted |
| Recheck Nonce Practices | same nonce **YES**; XOR equal **YES** | same nonce **NO**; XOR equal **NO** |
| Compare (legacy / current) | MD5 absent FAIL · Tampered rejected FAIL · Fresh nonce FAIL · Store/load PASS | all four PASS |

The nonce, checksums and record text for the legacy module are identical on every run. Modernized nonces and ciphertext are random by design.

## Where the flaws are and what the correction changes
- **MD5 checksum:** `hashlib.md5(...)` in `store_record` and `load_record`. Unkeyed, so an attacker who changes the data simply recomputes it.
- **Unauthenticated cipher:** `aes_ctr(...)` with `MODE = "AES-256-CTR"`. Flipping ciphertext bits flips the same plaintext bits and nothing detects it.
- **Hard-coded, reused nonce:** `NONCE = b"legacy-nonce-001"`, used for every record, so records share a keystream.
- **Correction (`reference/modernized_storage.py`):** AES-256-GCM through `AESGCM`; `os.urandom(12)` creates a new nonce per encryption, stored with the ciphertext; the MD5 checksum is removed; a record that fails authentication raises an error instead of returning data. Function names and stored field names are unchanged.

## What Compare and the checks measure
The checks run against the module's **behavior**, not its source text, so any reasonable assistant rewrite is judged fairly: the stored record must not contain the MD5 of the plaintext; a tampered record must be rejected; three encryptions must produce three different nonces; and the original records must still store and load.

## Keeping an assistant rewrite compatible
The app expects `store_record(record_id, plaintext)` to return a dict with `nonce` and `ciphertext` fields (hex strings) plus `record_id`, and `load_record(stored)` to return the text or raise on failure. `demo1_modernize_prompt.txt` asks for exactly this and points the assistant at `crypto_helper.AESGCM`, which has the same call shape as the `cryptography` package's `AESGCM`.

## Troubleshooting
- **Blank page / "React is not defined":** the browser cannot reach cdnjs.cloudflare.com. Check internet or proxy, then press Ctrl+F5.
- **`python` not recognized:** use `py app.py`.
- **Port 8002 in use:** stop the earlier run (Ctrl+C) and restart.
- **Red "Module error: …" message:** a typo in `storage_module.py`; the message names the line. Fix, save, click again.
- **"Store the records first."** Click **Store Records**, then retry. After changing the module, click **Reset Demo** and store again.
- **"Not signed in":** the server was restarted; sign in again.
- **Assistant imports `cryptography` and the module fails:** that package is intentionally not required here; ask it to use `crypto_helper.AESGCM`.

## Reset
Click **Reset Demo**. To restore the legacy module: copy `backend/reference/legacy_storage.py` over `backend/storage_module.py`.

## Scope
Demo 1 only. The committed connection string and its secret scan belong to Demo 2 (`course5-demo2`).
