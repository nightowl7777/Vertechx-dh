# Vertechx-dh
# Ghost Paper (Tripwire)

**Zero-exposure exam paper control — from automated assembly to exam-hall delivery.**

Built by **Team Double Helix** (*Anagha R.M & Anushree R.Vittal*) for the **Vertechx 14.0 Hackathon** at MVJ College of Engineering.

---

## Why We Built This

Every year, major university and competitive exams get canceled or postponed because question papers leak hours before the test begins. When we looked into how papers are actually distributed, we noticed four recurring weak spots:

1. **Human handling before exam day:** Someone almost always touches an unencrypted Word document or PDF before printing.
2. **Single-key risk:** If one admin account or master password is compromised, the entire exam is exposed.
3. **Weak internet at remote centers:** Rural exam centers often struggle to download large PDFs right before the bell rings.
4. **Untraceable leaks:** When hundreds of centers receive the exact same PDF, it is nearly impossible to prove where a leaked copy came from.

**Ghost Paper (Tripwire)** fixes all four in one workflow: nobody sees the paper before the exam, no single person can unlock it alone, offline centers can open it with a tiny SMS/QR code, and every copy carries a forensic trail.

---

## How It Works

### 1. Blind Automated Assembly & Sealing
Instead of a professor manually compiling a file on a personal laptop, the server draws **90 balanced questions** directly in memory from a 3,000-question bank (`9` questions across `10` topics, capped at `6` questions per setter) or accepts an uploaded PDF. It immediately encrypts the file using **AES-256-GCM**, splits the decryption key into **5 shares**, and wipes the master key from memory.

### 2. Time-Locked 3-of-5 Shamir Trustee Quorum
Using **3-of-5 Shamir Secret Sharing** over $GF(257)$, at least **3 out of 5 trustees** must approve before a paper can be decrypted. Even then, approvals are locked behind staggered server-side countdown windows:
* **Window 1:** Opens **30 minutes** before the exam (`T-30m`)
* **Window 2:** Opens **15 minutes** before the exam (`T-15m`)
* **Window 3:** Opens **5 minutes** before the exam (`T-5m`)

### 3. Active Tamper Tripwire
Every sealed bundle is fingerprinted with a **SHA-256 hash**. If anyone alters even a single byte of the encrypted file on disk, the hash check fails, all existing trustee approvals are wiped immediately, and the paper locks down.

### 4. Online & 104-Byte Offline Center Delivery
Once 3 trustees release their shares, verified exam centers (`CTR-001` to `CTR-500`) receive the paper in one of two ways:
* **Connected Centers:** Download a uniquely watermarked PDF on demand.
* **Air-Gapped / Rural Centers:** Receive a **104-byte HMAC-signed release packet** (small enough to fit inside a single SMS or QR code) to unlock a pre-distributed encrypted file completely offline.

### 5. Forensic Leak Attribution & Tamper-Evident Logs
Every downloaded PDF is stamped with a unique **Copy ID** (`GP-XXXXXXXX`) both visibly across every page and invisibly inside the PDF metadata. If a leaked PDF surfaces online, uploading it to the **Trace** console immediately identifies the exact center, user account, IP address, and download timestamp. Every system action is recorded in a **SHA-256 hash-chained audit ledger** so logs cannot be silently edited or deleted.

---

## Tech Stack & Project Structure

* **Backend:** Python, FastAPI, Uvicorn (`backend/main.py`)
* **Cryptography & Forensics:** Custom AES-256-GCM, Shamir Secret Sharing ($GF(257)$), HMAC-SHA256 tokens, ReportLab & PyPDF watermarking (`backend/security.py`)
* **Database:** SQLite (`ghost_paper.db`) with a hash-chained audit log
* **Frontend:** Single-page role-isolated control portal (`frontend/index.html`)

```text
Vertechx-dh/
├── backend/
│   ├── main.py          # FastAPI routes, role auth, time gates & seeded ecosystem
│   └── security.py      # AES-256-GCM, Shamir 3-of-5, 104-byte SMS tokens & PDF tracing
├── frontend/
│   └── index.html       # Tripwire role-based UI (Admin, Faculty, Trustees, Student)
├── storage/
│   └── encrypted/       # Sealed AES-256 exam bundles
├── ghost_paper.db       # Auto-seeded SQLite database (created on first run)
└── requirements.txt     # Python dependencies
```

---

## Getting Started Locally

### 1. Clone the Repository
```bash
git clone https://github.com/nightowl7777/Vertechx-dh.git
cd Vertechx-dh
```

### 2. Install Dependencies
Make sure you have Python 3.10+ installed, then run:
```bash
pip install -r requirements.txt
```

### 3. Start the Server
Run Uvicorn from the root project folder:
```bash
uvicorn backend.main:app --reload
```

### 4. Open the Control Portal
Visit **`http://127.0.0.1:8000`** in your browser. On startup, the server automatically seeds a **3,000-question bank**, **500 exam centers**, and **8 demo role accounts** so you can test the full lifecycle right away.

---

## Demo Accounts (Pre-Seeded)

You can click any profile card directly on the login screen to sign in, or use these credentials across multiple browser tabs to test concurrent trustee approvals:

| Role | Email | Password | What It Can Do |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin@mvj.edu` | `admin123` | Release papers to centers, generate offline SMS tokens, trace leaks & inspect audit logs |
| **Faculty** | `faculty@mvj.edu` | `faculty123` | Auto-assemble 90-question papers or upload and seal custom PDFs |
| **Trustee 1–5** | `trustee1@mvj.edu` – `trustee5@mvj.edu` | `trustee123` | Release individual Shamir key shares inside active pre-exam windows |
| **Student** | `student@mvj.edu` | `student123` | View read-only exam status (strictly blocked from sealed papers) |

*(Note: Three consecutive failed password attempts automatically lock an account and raise a critical security alert in the audit chain.)*

---

## Quick Demo Flow

1. **Sign in as Faculty** and seal a new 90-question paper.
2. Open two extra browser tabs and sign in as **Trustee 1**, **Trustee 2**, and **Trustee 3** to release 3 of the 5 key shares.
3. **Sign in as Admin**, select an exam center (e.g., `CTR-001`), and download a watermarked PDF or generate a 104-byte offline SMS/QR unlock token.
4. Go to the **Trace** tab as Admin and upload the downloaded PDF to see instant leak attribution in action.

---

## Future Roadmap

* **Hardware-Backed Trustee Keys:** Bind trustee share releases to FIDO2 / WebAuthn biometrics or hardware security keys.
* **Camera-Resilient Glyph Watermarking:** Encode center IDs into subtle font spacing and kerning so even smartphone photos of printed papers can be traced.
* **Offline Mobile Verifier App:** Dedicated Android/iOS QR scanner app for superintendents at zero-connectivity centers.

---

## Team Double Helix

* **Anagha R.M**
* **Anushree R.Vittal**

*Developed for Vertechx 14.0 Hackathon — MVJ College of Engineering.*
