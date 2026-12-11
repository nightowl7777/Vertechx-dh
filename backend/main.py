import os
import io
import json
import uuid
import time
import base64
import random
import hashlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Request, Header
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from sqlalchemy import create_engine, Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from backend.security import (
    compute_sha256,
    generate_paper_aes_key,
    encrypt_with_key,
    decrypt_with_key,
    split_secret_3_of_5,
    reconstruct_secret_from_shares,
    sign_trustee_share_release,
    verify_trustee_share_release,
    build_offline_release_payload,
    verify_and_unwrap_offline_payload,
    apply_forensic_watermark,
    extract_trace_id,
    compute_log_hash,
)

os.makedirs("storage/encrypted", exist_ok=True)

JWT_SECRET = os.getenv("JWT_SECRET", "GHOST_PAPER_JWT_SECRET_2026")
DATABASE_URL = "sqlite:///./ghost_paper.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

TOPICS = [
    "Algorithms", "Data Structures", "Operating Systems", "Computer Networks", "DBMS",
    "Cryptography", "Compiler Design", "Digital Logic", "Machine Learning", "Distributed Systems"
]

STAGE_OFFSETS_SEC = [1800, 900, 300]


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False)
    trustee_slot = Column(Integer, nullable=True)
    failed_attempts = Column(Integer, default=0)
    is_locked = Column(Boolean, default=False)


class ExamCenter(Base):
    __tablename__ = "exam_centers"
    id = Column(Integer, primary_key=True, index=True)
    center_code = Column(String, unique=True, index=True, nullable=False)
    credential_secret = Column(String, nullable=False)
    is_offline = Column(Boolean, default=False)


class QuestionBankItem(Base):
    __tablename__ = "question_bank"
    id = Column(Integer, primary_key=True, index=True)
    topic_id = Column(Integer, nullable=False)
    topic_name = Column(String, nullable=False)
    setter_id = Column(Integer, nullable=False)
    marks = Column(Integer, default=1)
    prompt = Column(String, nullable=False)


class QuestionPaper(Base):
    __tablename__ = "question_papers"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    subject_code = Column(String, nullable=False)
    uploaded_by = Column(String, nullable=False)
    encrypted_filepath = Column(String, nullable=False)
    sha256_hash = Column(String, nullable=False)
    rules_verified = Column(Boolean, default=True)
    encrypted_shares_json = Column(String, nullable=False)
    authorized_shares_json = Column(String, default="{}")
    approval_mask = Column(Integer, default=0)
    status = Column(String, default="AWAITING_TRUSTEE_QUORUM")
    constraint_summary = Column(String, default="")
    exam_start_epoch = Column(Integer, nullable=False)
    created_at = Column(String, nullable=False)


class CopyWatermark(Base):
    __tablename__ = "copy_watermarks"
    copy_id = Column(String, primary_key=True, index=True)
    paper_id = Column(Integer, ForeignKey("question_papers.id"))
    user_email = Column(String, nullable=False)
    user_name = Column(String, nullable=False)
    user_role = Column(String, nullable=False)
    center_code = Column(String, default="ONLINE-HQ")
    ip_address = Column(String, nullable=False)
    downloaded_at = Column(String, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String, nullable=False)
    actor_email = Column(String, nullable=False)
    action = Column(String, nullable=False)
    details = Column(String, nullable=False)
    severity = Column(String, default="INFO")
    prev_hash = Column(String, nullable=False)
    entry_hash = Column(String, nullable=False)


Base.metadata.create_all(bind=engine)


def hash_pw(pw: str) -> str:
    return hashlib.sha256(f"SALT_GP_{pw}".encode()).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def add_audit_log(db: Session, actor: str, action: str, details: str, severity: str = "INFO"):
    last_log = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_log.entry_hash if last_log else "0" * 64
    ts = now_iso()
    entry_hash = compute_log_hash(prev_hash, ts, actor, action, details)
    db.add(AuditLog(
        timestamp=ts,
        actor_email=actor,
        action=action,
        details=details,
        severity=severity,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    ))
    db.commit()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def seed_ecosystem():
    db = SessionLocal()
    try:
        default_users = [
            User(name="Dr. Admin SOC", email="admin@mvj.edu", password_hash=hash_pw("admin123"), role="ADMIN"),
            User(name="Prof. Ananya (Setter)", email="faculty@mvj.edu", password_hash=hash_pw("faculty123"), role="FACULTY"),
            User(name="Student Candidate (1BG25CS021)", email="student@mvj.edu", password_hash=hash_pw("student123"), role="STUDENT"),
            User(name="Trustee 1 (Blind Keyholder)", email="trustee1@mvj.edu", password_hash=hash_pw("trustee123"), role="TRUSTEE", trustee_slot=1),
            User(name="Trustee 2 (Blind Keyholder)", email="trustee2@mvj.edu", password_hash=hash_pw("trustee123"), role="TRUSTEE", trustee_slot=2),
            User(name="Trustee 3 (Blind Keyholder)", email="trustee3@mvj.edu", password_hash=hash_pw("trustee123"), role="TRUSTEE", trustee_slot=3),
            User(name="Trustee 4 (Blind Keyholder)", email="trustee4@mvj.edu", password_hash=hash_pw("trustee123"), role="TRUSTEE", trustee_slot=4),
            User(name="Trustee 5 (Blind Keyholder)", email="trustee5@mvj.edu", password_hash=hash_pw("trustee123"), role="TRUSTEE", trustee_slot=5),
        ]
        for u in default_users:
            if not db.query(User).filter(User.email == u.email).first():
                db.add(u)
        db.commit()

        if db.query(ExamCenter).count() == 0:
            centers = []
            for i in range(1, 501):
                code = f"CTR-{i:03d}"
                secret = f"SEC-{hashlib.sha256(code.encode()).hexdigest()[:10].upper()}"
                is_offline = (i % 5 == 0)
                centers.append(ExamCenter(id=i, center_code=code, credential_secret=secret, is_offline=is_offline))
            db.bulk_save_objects(centers)
            db.commit()

        if db.query(QuestionBankItem).count() == 0:
            items = []
            qid = 1
            for setter in range(1, 41):
                for idx in range(75):
                    topic_id = (setter + idx) % 10
                    items.append(QuestionBankItem(
                        id=qid,
                        topic_id=topic_id,
                        topic_name=TOPICS[topic_id],
                        setter_id=setter,
                        marks=1,
                        prompt=f"Q{qid} [{TOPICS[topic_id]} | Setter-{setter:02d}]: Analyze & solve problem #{qid} (1 Mark)",
                    ))
                    qid += 1
            db.bulk_save_objects(items)
            db.commit()
    finally:
        db.close()


seed_ecosystem()

app = FastAPI(title="GHOST PAPER — Zero-Exposure Staggered Time-Lock Exam Platform")


class LoginRequest(BaseModel):
    email: str
    password: str


def get_current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid token")
    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        user = db.query(User).filter(User.email == payload["sub"]).first()
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")


@app.post("/api/login")
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email.strip().lower()).first()
    ip = request.client.host if request.client else "127.0.0.1"
    if not user:
        add_audit_log(db, req.email, "FAILED_LOGIN", f"Unknown user from {ip}", "WARNING")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if user.is_locked:
        raise HTTPException(status_code=403, detail="Account locked after 3 failed attempts.")
    if user.password_hash != hash_pw(req.password):
        user.failed_attempts += 1
        if user.failed_attempts >= 3:
            user.is_locked = True
            db.commit()
            add_audit_log(db, user.email, "BRUTE_FORCE_LOCKOUT", f"Locked after 3 failed logins from {ip}", "CRITICAL")
            raise HTTPException(status_code=403, detail="Account locked after 3 failed attempts!")
        db.commit()
        raise HTTPException(status_code=401, detail=f"Invalid password ({user.failed_attempts}/3)")

    user.failed_attempts = 0
    db.commit()
    token = jwt.encode(
        {"sub": user.email, "role": user.role, "exp": datetime.now(timezone.utc) + timedelta(hours=12)},
        JWT_SECRET,
        algorithm="HS256",
    )
    add_audit_log(db, user.email, "LOGIN_SUCCESS", f"Authenticated ({user.role})", "INFO")
    return {"token": token, "user": {"name": user.name, "email": user.email, "role": user.role, "trustee_slot": user.trustee_slot}}


# ---------------- STAGE 1 & 2: AUTOMATED ASSEMBLY + DKG KEY SPLIT ----------------
def assemble_constrained_paper(db: Session, max_retries: int = 25) -> list[QuestionBankItem]:
    all_items = db.query(QuestionBankItem).all()
    by_topic: dict[int, list[QuestionBankItem]] = {t: [] for t in range(10)}
    for item in all_items:
        by_topic[item.topic_id].append(item)

    for _ in range(1, max_retries + 1):
        chosen: list[QuestionBankItem] = []
        setter_counts: Counter[int] = Counter()
        failed_attempt = False

        topic_order = list(range(10))
        random.shuffle(topic_order)

        for t in topic_order:
            candidates = list(by_topic[t])
            random.shuffle(candidates)
            candidates.sort(key=lambda q: setter_counts[q.setter_id])
            picked_for_topic = 0
            for q in candidates:
                if setter_counts[q.setter_id] < 6:
                    chosen.append(q)
                    setter_counts[q.setter_id] += 1
                    picked_for_topic += 1
                    if picked_for_topic == 9:
                        break
            if picked_for_topic < 9:
                failed_attempt = True
                break

        if failed_attempt:
            continue

        if len(chosen) != 90 or sum(q.marks for q in chosen) != 90:
            continue
        topic_counts = Counter(q.topic_id for q in chosen)
        if any(topic_counts[t] != 9 for t in range(10)):
            continue
        if max(setter_counts.values()) > 6:
            continue

        chosen.sort(key=lambda q: (q.topic_id, q.id))
        return chosen

    raise RuntimeError("Failed to assemble a valid 90-question paper within retry budget")


def render_paper_pdf(title: str, subject_code: str, questions: list[QuestionBankItem]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    y = 740
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, f"MVJCE GHOST PAPER — {subject_code}: {title}")
    y -= 18
    c.setFont("Helvetica", 10)
    c.drawString(50, y, "Automated Rules: 90 Questions | 9 per Topic (10 Topics) | 1 Mark Each | Max 6 per Setter")
    y -= 24

    for idx, q in enumerate(questions, 1):
        if y < 65:
            c.showPage()
            y = 750
            c.setFont("Helvetica", 10)
        c.drawString(50, y, f"{idx:02d}. {q.prompt}")
        y -= 14

    c.save()
    return buf.getvalue()


def _store_with_threshold_dkg(
    db: Session,
    user: User,
    subject_code: str,
    title: str,
    raw_pdf: bytes,
    summary: str,
    exam_starts_in_minutes: int = 30,
) -> QuestionPaper:
    sha256_digest = compute_sha256(raw_pdf)
    ephemeral_key = generate_paper_aes_key()
    enc_blob = encrypt_with_key(raw_pdf, ephemeral_key)
    shares_map = split_secret_3_of_5(ephemeral_key)
    del ephemeral_key

    enc_path = os.path.join("storage", "encrypted", f"{uuid.uuid4().hex}.enc")
    with open(enc_path, "wb") as f:
        f.write(enc_blob)

    exam_epoch = int(time.time()) + max(1, exam_starts_in_minutes) * 60

    paper = QuestionPaper(
        title=title.strip(),
        subject_code=subject_code.strip().upper(),
        uploaded_by=user.email,
        encrypted_filepath=enc_path,
        sha256_hash=sha256_digest,
        rules_verified=True,
        encrypted_shares_json=json.dumps({str(k): v for k, v in shares_map.items()}),
        authorized_shares_json="{}",
        approval_mask=0,
        status="AWAITING_TRUSTEE_QUORUM",
        constraint_summary=summary,
        exam_start_epoch=exam_epoch,
        created_at=now_iso(),
    )
    db.add(paper)
    db.commit()
    db.refresh(paper)

    add_audit_log(
        db,
        user.email,
        "STAGGERED_TIMELOCK_SEALED",
        f"Paper #{paper.id} sealed (SHA256 {sha256_digest[:12]}...) with staggered windows T-30m / T-15m / T-5m",
        "INFO",
    )
    return paper


class GeneratePaperRequest(BaseModel):
    subject_code: str
    title: str
    exam_starts_in_minutes: int = 30


@app.post("/api/papers/generate")
def generate_paper(req: GeneratePaperRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("FACULTY", "ADMIN"):
        raise HTTPException(status_code=403, detail="Only Faculty/Admin can trigger paper assembly")

    questions = assemble_constrained_paper(db)
    raw_pdf = render_paper_pdf(req.title, req.subject_code.upper(), questions)
    setter_max = max(Counter(q.setter_id for q in questions).values())
    summary = f"90 Qs | 9/topic x 10 | 90 Marks | Max {setter_max}/setter"
    paper = _store_with_threshold_dkg(db, user, req.subject_code, req.title, raw_pdf, summary, req.exam_starts_in_minutes)
    return {"paper_id": paper.id, "sha256": paper.sha256_hash, "constraint_summary": summary, "exam_start_epoch": paper.exam_start_epoch}


@app.post("/api/papers/upload")
async def upload_custom_paper(
    subject_code: str = Form(...),
    title: str = Form(...),
    exam_starts_in_minutes: int = Form(30),
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.role not in ("FACULTY", "ADMIN"):
        raise HTTPException(status_code=403, detail="Only Faculty/Admin can upload papers")
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only PDF files are accepted")

    raw_pdf = await file.read()
    summary = f"Custom PDF ({file.filename} • {round(len(raw_pdf)/1024, 1)} KB)"
    paper = _store_with_threshold_dkg(db, user, subject_code, title, raw_pdf, summary, exam_starts_in_minutes)
    return {"paper_id": paper.id, "sha256": paper.sha256_hash, "constraint_summary": summary, "exam_start_epoch": paper.exam_start_epoch}


# ---------------- STAGE 3: STAGGERED TIME-LOCKED 3-OF-5 BLIND TRUSTEES ----------------
def _compute_schedule(paper: QuestionPaper, now_ts: Optional[int] = None) -> dict:
    now_val = int(time.time()) if now_ts is None else now_ts
    count = bin(paper.approval_mask).count("1")
    windows = []
    for idx, offset in enumerate(STAGE_OFFSETS_SEC, 1):
        unlock_at = paper.exam_start_epoch - offset
        rem = max(0, unlock_at - now_val)
        windows.append({
            "step": idx,
            "label": f"T-{offset // 60}m",
            "unlock_epoch": unlock_at,
            "seconds_remaining": rem,
            "unlocked": rem == 0,
        })

    if count >= 3:
        next_step = None
        next_seconds_remaining = 0
        can_approve_now = False
    else:
        next_w = windows[count]
        next_step = count + 1
        next_seconds_remaining = next_w["seconds_remaining"]
        can_approve_now = next_w["unlocked"]

    return {
        "server_epoch": now_val,
        "exam_start_epoch": paper.exam_start_epoch,
        "seconds_to_exam": max(0, paper.exam_start_epoch - now_val),
        "windows": windows,
        "next_step": next_step,
        "next_seconds_remaining": next_seconds_remaining,
        "can_approve_now": can_approve_now,
    }


@app.get("/api/papers")
def list_papers(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    papers = db.query(QuestionPaper).order_by(QuestionPaper.id.desc()).all()
    now_ts = int(time.time())
    return [
        {
            "id": p.id,
            "title": p.title,
            "subject_code": p.subject_code,
            "uploaded_by": p.uploaded_by,
            "sha256_hash": p.sha256_hash,
            "rules_verified": p.rules_verified,
            "approval_mask": p.approval_mask,
            "approvals_count": bin(p.approval_mask).count("1"),
            "status": p.status,
            "constraint_summary": p.constraint_summary,
            "schedule": _compute_schedule(p, now_ts),
        }
        for p in papers
    ]


@app.post("/api/papers/{paper_id}/advance-clock")
def advance_demo_clock(paper_id: int, minutes: int = 15, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only Admin SOC can simulate clock advance")
    paper = db.query(QuestionPaper).filter(QuestionPaper.id == paper_id).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Paper not found")
    paper.exam_start_epoch -= minutes * 60
    db.commit()
    add_audit_log(db, user.email, "DEMO_CLOCK_ADVANCED", f"Simulated +{minutes}m time progression on Paper #{paper.id}", "WARNING")
    return {"exam_start_epoch": paper.exam_start_epoch, "schedule": _compute_schedule(paper)}


@app.post("/api/papers/{paper_id}/simulate-tamper")
def simulate_file_tamper(paper_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only Admin SOC can run tamper simulation")
    paper = db.query(QuestionPaper).filter(QuestionPaper.id == paper_id).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Paper not found")

    with open(paper.encrypted_filepath, "rb") as f:
        blob = bytearray(f.read())
    if len(blob) > 10:
        blob[-5] ^= 0xFF
    with open(paper.encrypted_filepath, "wb") as f:
        f.write(bytes(blob))

    paper.approval_mask = 0
    paper.authorized_shares_json = "{}"
    paper.status = "TAMPER_INVALIDATED"
    db.commit()

    add_audit_log(
        db,
        user.email,
        "TAMPER_DETECTED_INVALIDATED",
        f"Ciphertext modification detected on Paper #{paper.id} — all trustee approvals wiped & locked!",
        "CRITICAL",
    )
    return {"status": paper.status, "message": "1 byte flipped in encrypted vault file. All trustee approvals invalidated!"}


@app.post("/api/papers/{paper_id}/approve")
def trustee_authorize_share(
    paper_id: int,
    slot: Optional[int] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.role not in ("TRUSTEE", "ADMIN"):
        raise HTTPException(status_code=403, detail="Only Security Release Trustees can authorize key shares")

    paper = db.query(QuestionPaper).filter(QuestionPaper.id == paper_id).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Paper not found")

    if paper.status == "TAMPER_INVALIDATED":
        raise HTTPException(status_code=403, detail="Paper invalidated due to tampering! Re-assemble a clean paper.")

    if not paper.rules_verified:
        raise HTTPException(status_code=403, detail="Automated rule verification failed")

    current_count = bin(paper.approval_mask).count("1")
    if current_count >= 3:
        raise HTTPException(status_code=400, detail="Quorum (3/5 shares) is already unlocked")

    sched = _compute_schedule(paper)
    if not sched["can_approve_now"]:
        rem = sched["next_seconds_remaining"]
        mins, secs = divmod(rem, 60)
        raise HTTPException(
            status_code=403,
            detail=f"Staggered Time-Lock active: Share #{current_count + 1}/3 unlocks in {mins:02d}m {secs:02d}s",
        )

    trustee_idx = user.trustee_slot if user.trustee_slot else (slot or 1)
    if not (1 <= trustee_idx <= 5):
        raise HTTPException(status_code=400, detail="Trustee slot must be 1..5")

    if paper.approval_mask & (1 << (trustee_idx - 1)):
        raise HTTPException(status_code=400, detail=f"Trustee #{trustee_idx} has already released their share")

    all_shares = json.loads(paper.encrypted_shares_json)
    auth_shares = json.loads(paper.authorized_shares_json or "{}")
    share_val = all_shares[str(trustee_idx)]

    sig = sign_trustee_share_release(trustee_idx, share_val, paper.sha256_hash, paper.subject_code)
    auth_shares[str(trustee_idx)] = {"share": share_val, "sig": sig, "sha256_bound": paper.sha256_hash}

    paper.authorized_shares_json = json.dumps(auth_shares)
    paper.approval_mask |= (1 << (trustee_idx - 1))
    count = bin(paper.approval_mask).count("1")
    if count >= 3:
        paper.status = "APPROVED"
    db.commit()

    window_label = sched["windows"][count - 1]["label"]
    add_audit_log(
        db,
        user.email,
        "TIMELOCK_SHARE_RELEASED",
        f"Trustee #{trustee_idx} unlocked Share {count}/3 during {window_label} window ({count}/5 total shares)",
        "INFO",
    )
    return {"approvals_count": count, "approval_mask": f"{paper.approval_mask:05b}", "status": paper.status}


def _reconstruct_and_decrypt_paper(paper: QuestionPaper, db: Session, actor_email: str) -> tuple[bytes, bytes]:
    if paper.status == "TAMPER_INVALIDATED":
        raise HTTPException(status_code=403, detail="Paper blocked: TAMPER_INVALIDATED")

    auth_shares = json.loads(paper.authorized_shares_json or "{}")
    valid_shares: dict[int, str] = {}
    for slot_str, entry in auth_shares.items():
        slot_num = int(slot_str)
        if entry.get("sha256_bound") != paper.sha256_hash:
            continue
        if verify_trustee_share_release(slot_num, entry["share"], paper.sha256_hash, paper.subject_code, entry["sig"]):
            valid_shares[slot_num] = entry["share"]

    if len(valid_shares) < 3:
        raise HTTPException(
            status_code=403,
            detail=f"Threshold crypto block: only {len(valid_shares)}/5 valid hash-bound trustee shares (need >= 3)",
        )

    reconstructed_key = reconstruct_secret_from_shares(valid_shares)
    with open(paper.encrypted_filepath, "rb") as f:
        enc_blob = f.read()

    try:
        decrypted_pdf = decrypt_with_key(enc_blob, reconstructed_key)
    except Exception:
        paper.approval_mask = 0
        paper.authorized_shares_json = "{}"
        paper.status = "TAMPER_INVALIDATED"
        db.commit()
        add_audit_log(db, actor_email, "TAMPER_DETECTED", f"Paper #{paper.id} ciphertext/key mismatch — approvals invalidated!", "CRITICAL")
        raise HTTPException(status_code=500, detail="Tamper detected! Previous trustee approvals invalidated.")

    if compute_sha256(decrypted_pdf) != paper.sha256_hash:
        paper.approval_mask = 0
        paper.authorized_shares_json = "{}"
        paper.status = "TAMPER_INVALIDATED"
        db.commit()
        add_audit_log(db, actor_email, "HASH_MISMATCH_INVALIDATED", f"Paper #{paper.id} hash changed — approvals invalidated!", "CRITICAL")
        raise HTTPException(status_code=500, detail="Document modified! Trustee approvals invalidated.")

    return reconstructed_key, decrypted_pdf


# ---------------- STAGE 4: CENTER CREDENTIALS + <= 200B OFFLINE PAYLOAD ----------------
class CenterReleaseRequest(BaseModel):
    center_code: str
    credential_secret: str


@app.post("/api/papers/{paper_id}/offline-release")
def generate_offline_packet(
    paper_id: int,
    req: CenterReleaseRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    paper = db.query(QuestionPaper).filter(QuestionPaper.id == paper_id).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Paper not found")

    reconstructed_key, _ = _reconstruct_and_decrypt_paper(paper, db, user.email)

    center = db.query(ExamCenter).filter(ExamCenter.center_code == req.center_code.strip().upper()).first()
    if not center or center.credential_secret != req.credential_secret.strip():
        add_audit_log(db, user.email, "INVALID_CENTER_CREDENTIAL", f"Rejected center {req.center_code}", "CRITICAL")
        raise HTTPException(status_code=403, detail="Invalid examination center credentials")

    raw_payload = build_offline_release_payload(
        paper_id=paper.id,
        center_id=center.id,
        trustee_mask=paper.approval_mask,
        release_epoch=int(time.time()),
        reconstructed_paper_key=reconstructed_key,
        center_secret=center.credential_secret,
    )
    b64_token = base64.urlsafe_b64encode(raw_payload).decode("ascii")
    unwrapped = verify_and_unwrap_offline_payload(raw_payload, center.id, center.credential_secret)

    add_audit_log(
        db,
        user.email,
        "OFFLINE_PAYLOAD_ISSUED",
        f"Issued {len(raw_payload)}B binary ({len(b64_token)}B base64) release payload to {center.center_code} via 3-of-5 Shamir reconstruction",
        "INFO",
    )
    return {
        "center_code": center.center_code,
        "is_offline_center": center.is_offline,
        "binary_size_bytes": len(raw_payload),
        "base64_size_bytes": len(b64_token),
        "max_allowed_bytes": 200,
        "offline_payload_base64": b64_token,
        "verification": {
            "center_code": unwrapped["center_code"],
            "approvals_count": unwrapped["approvals_count"],
            "trustee_mask": unwrapped["trustee_mask"],
            "reconstructed_key_preview": unwrapped["reconstructed_key_bytes"].hex()[:16] + "...",
        },
    }


class OfflineUnlockRequest(BaseModel):
    center_code: str
    credential_secret: str
    offline_payload_base64: str


@app.post("/api/offline-center/unlock")
def offline_center_simulate_unlock(
    req: OfflineUnlockRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    center = db.query(ExamCenter).filter(ExamCenter.center_code == req.center_code.strip().upper()).first()
    if not center or center.credential_secret != req.credential_secret.strip():
        raise HTTPException(status_code=403, detail="Invalid center code or center secret!")

    try:
        raw_bytes = base64.urlsafe_b64decode(req.offline_payload_base64.strip().encode("ascii"))
        unwrapped = verify_and_unwrap_offline_payload(raw_bytes, center.id, center.credential_secret)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Token verification failed: {exc}")

    paper = db.query(QuestionPaper).filter(QuestionPaper.id == unwrapped["paper_id"]).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Pre-staged encrypted file not found for this token")

    with open(paper.encrypted_filepath, "rb") as f:
        enc_blob = f.read()

    try:
        decrypted_pdf = decrypt_with_key(enc_blob, unwrapped["reconstructed_key_bytes"])
    except Exception:
        raise HTTPException(status_code=400, detail="Local file tampered or corrupted — offline decryption aborted!")

    if compute_sha256(decrypted_pdf) != paper.sha256_hash:
        raise HTTPException(status_code=400, detail="SHA-256 mismatch on pre-staged file!")

    add_audit_log(
        db,
        user.email,
        "OFFLINE_CENTER_UNLOCKED",
        f"Air-gapped center {center.center_code} verified {len(raw_bytes)}B SMS/QR token & decrypted Paper #{paper.id}",
        "INFO",
    )
    return {
        "unlocked": True,
        "center_code": center.center_code,
        "paper_id": paper.id,
        "subject_code": paper.subject_code,
        "title": paper.title,
        "sha256_verified": paper.sha256_hash[:20] + "...",
        "decrypted_pdf_kb": round(len(decrypted_pdf) / 1024, 1),
        "approvals_verified": unwrapped["approvals_count"],
    }


@app.get("/api/papers/{paper_id}/download")
def download_watermarked_paper(
    paper_id: int,
    center_code: str = "CTR-005",
    credential_secret: Optional[str] = None,
    request: Request = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    paper = db.query(QuestionPaper).filter(QuestionPaper.id == paper_id).first()
    if not paper:
        raise HTTPException(status_code=404, detail="Paper not found")

    center = db.query(ExamCenter).filter(ExamCenter.center_code == center_code.strip().upper()).first()
    if not center:
        raise HTTPException(status_code=404, detail="Center not found (use CTR-001..CTR-500)")
    if not credential_secret or center.credential_secret != credential_secret.strip():
        add_audit_log(db, user.email, "INVALID_CENTER_CREDENTIAL", f"Blocked download for {center_code}", "CRITICAL")
        raise HTTPException(status_code=403, detail="Valid examination center credentials required before release")

    _, decrypted_pdf = _reconstruct_and_decrypt_paper(paper, db, user.email)

    copy_id = f"GP-{uuid.uuid4().hex[:8].upper()}"
    ts = now_iso()
    ip = request.client.host if request and request.client else "127.0.0.1"
    label = f"{center.center_code} ({user.email})"

    watermarked_pdf = apply_forensic_watermark(decrypted_pdf, copy_id, label, ts)

    db.add(CopyWatermark(
        copy_id=copy_id,
        paper_id=paper.id,
        user_email=user.email,
        user_name=user.name,
        user_role=user.role,
        center_code=center.center_code,
        ip_address=ip,
        downloaded_at=ts,
    ))
    db.commit()

    add_audit_log(db, user.email, "FORENSIC_COPY_ISSUED", f"Reconstructed via 3-of-5 shares & issued Copy {copy_id} to {center.center_code}", "INFO")
    return StreamingResponse(
        io.BytesIO(watermarked_pdf),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{paper.subject_code}_{center.center_code}_{copy_id}.pdf"'},
    )


@app.post("/api/investigate")
async def investigate_leak(file: UploadFile = File(...), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin SOC clearance required")

    trace = extract_trace_id(await file.read())
    copy_id = trace["copy_id"]
    if not copy_id:
        return {"found": False, "message": "No Ghost Paper forensic signature detected."}

    record = db.query(CopyWatermark).filter(CopyWatermark.copy_id == copy_id).first()
    if not record:
        return {"found": False, "copy_id": copy_id, "message": f"Trace ID {copy_id} not in registry."}

    paper = db.query(QuestionPaper).filter(QuestionPaper.id == record.paper_id).first()
    add_audit_log(db, user.email, "LEAK_ATTRIBUTED", f"Matched Copy {copy_id} -> {record.center_code} / {record.user_email}", "CRITICAL")
    return {
        "found": True,
        "copy_id": copy_id,
        "detection_method": trace["method"],
        "center_code": record.center_code,
        "suspect_name": record.user_name,
        "suspect_email": record.user_email,
        "downloaded_at": record.downloaded_at,
        "ip_address": record.ip_address,
        "paper_title": paper.title if paper else "Unknown",
    }


@app.get("/api/ecosystem/stats")
def ecosystem_stats(db: Session = Depends(get_db)):
    total_centers = db.query(ExamCenter).count()
    offline_centers = db.query(ExamCenter).filter(ExamCenter.is_offline == True).count()
    total_questions = db.query(QuestionBankItem).count()
    sample_offline = db.query(ExamCenter).filter(ExamCenter.center_code == "CTR-005").first()
    return {
        "total_centers": total_centers,
        "offline_centers": offline_centers,
        "offline_pct": round((offline_centers / total_centers) * 100, 1) if total_centers else 0,
        "total_questions": total_questions,
        "sample_center": {
            "center_code": sample_offline.center_code if sample_offline else "CTR-005",
            "credential_secret": sample_offline.credential_secret if sample_offline else "",
            "is_offline": True,
        },
    }


@app.get("/api/admin/overview")
def admin_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin access required")
    logs = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    chain_valid = True
    prev = "0" * 64
    for l in logs:
        if l.prev_hash != prev or l.entry_hash != compute_log_hash(prev, l.timestamp, l.actor_email, l.action, l.details):
            chain_valid = False
            break
        prev = l.entry_hash

    return {
        "stats": {
            "total_papers": db.query(QuestionPaper).count(),
            "watermarked_copies": db.query(CopyWatermark).count(),
            "critical_alerts": sum(1 for l in logs if l.severity == "CRITICAL"),
            "chain_valid": chain_valid,
        },
        "logs": [
            {
                "timestamp": l.timestamp,
                "actor": l.actor_email,
                "action": l.action,
                "details": l.details,
                "severity": l.severity,
                "hash": l.entry_hash[:12],
            }
            for l in reversed(logs[-25:])
        ],
    }


@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    with open("frontend/index.html", "r", encoding="utf-8") as f:
        return f.read()
