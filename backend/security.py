import os
import re
import io
import hmac
import struct
import base64
import secrets
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen import canvas
from reportlab.lib.colors import Color

# 257 is prime > 255, enabling exact Shamir Secret Sharing over GF(257) per byte
_PRIME = 257
TRUSTEE_SIGNING_SECRET = hashlib.sha256(b"GHOST_PAPER_5_TRUSTEES_QUORUM_KEY_2026").digest()


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_paper_aes_key() -> bytes:
    return secrets.token_bytes(32)


def encrypt_with_key(plaintext: bytes, key: bytes) -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    return nonce + aesgcm.encrypt(nonce, plaintext, None)


def decrypt_with_key(blob: bytes, key: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(blob[:12], blob[12:], None)


# ---------------- 3-OF-5 SHAMIR THRESHOLD CRYPTOGRAPHY (GF(257)) ----------------
def split_secret_3_of_5(secret: bytes) -> dict[int, str]:
    """
    Splits a 32-byte AES paper key into 5 independent cryptographic shares (x = 1..5)
    using degree-2 polynomials over GF(257). Any 3 shares reconstruct the exact key;
    2 or fewer shares reveal zero information.
    """
    shares_raw: dict[int, list[int]] = {x: [] for x in range(1, 6)}
    for byte_val in secret:
        c1 = secrets.randbelow(_PRIME)
        c2 = secrets.randbelow(_PRIME)
        for x in range(1, 6):
            y = (byte_val + c1 * x + c2 * (x * x)) % _PRIME
            shares_raw[x].append(y)

    encoded: dict[int, str] = {}
    for x in range(1, 6):
        packed = struct.pack(">32H", *shares_raw[x])
        encoded[x] = base64.urlsafe_b64encode(packed).decode("ascii")
    return encoded


def reconstruct_secret_from_shares(shares: dict[int, str]) -> bytes:
    """
    Reconstructs the 32-byte AES paper key from >= 3 trustee key shares via
    Lagrange interpolation at x = 0 over GF(257).
    """
    if len(shares) < 3:
        raise ValueError(f"Threshold failure: need at least 3 trustee key shares, got {len(shares)}")

    selected_xs = sorted(shares.keys())[:3]
    ys_by_x: dict[int, tuple[int, ...]] = {}
    for x in selected_xs:
        raw = base64.urlsafe_b64decode(shares[x].encode("ascii"))
        ys_by_x[x] = struct.unpack(">32H", raw)

    # Precompute Lagrange basis coefficients L_i(0) mod 257
    lagrange_coeffs: dict[int, int] = {}
    for xi in selected_xs:
        num = 1
        den = 1
        for xj in selected_xs:
            if xi != xj:
                num = (num * (-xj)) % _PRIME
                den = (den * (xi - xj)) % _PRIME
        lagrange_coeffs[xi] = (num * pow(den, -1, _PRIME)) % _PRIME

    recovered = bytearray(32)
    for byte_idx in range(32):
        val = 0
        for xi in selected_xs:
            val = (val + ys_by_x[xi][byte_idx] * lagrange_coeffs[xi]) % _PRIME
        if val > 255:
            raise ValueError("Corrupted share or tampered key reconstruction")
        recovered[byte_idx] = val
    return bytes(recovered)


def sign_trustee_share_release(trustee_slot: int, share_b64: str, paper_sha256: str, subject_code: str) -> str:
    """
    Binds a trustee's cryptographic authorization directly to the post-review SHA-256 hash
    and subject code so any modification invalidates the signature.
    """
    msg = f"SLOT:{trustee_slot}|SHA256:{paper_sha256}|SUB:{subject_code}|SHARE:{share_b64}".encode("utf-8")
    return hmac.new(TRUSTEE_SIGNING_SECRET, msg, hashlib.sha256).hexdigest()


def verify_trustee_share_release(trustee_slot: int, share_b64: str, paper_sha256: str, subject_code: str, sig: str) -> bool:
    expected = sign_trustee_share_release(trustee_slot, share_b64, paper_sha256, subject_code)
    return hmac.compare_digest(expected, sig)


# ---------------- CENTER CREDENTIALS + <= 200B OFFLINE PAYLOAD ----------------
def derive_center_key(center_code: str, center_secret: str) -> bytes:
    return hashlib.sha256(f"{center_code}:{center_secret}".encode("utf-8")).digest()


def build_offline_release_payload(
    paper_id: int,
    center_id: int,
    trustee_mask: int,
    release_epoch: int,
    reconstructed_paper_key: bytes,
    center_secret: str,
) -> bytes:
    if bin(trustee_mask & 0b11111).count("1") < 3:
        raise ValueError("Quorum violation: at least 3 of 5 trustee approvals required")
    if not (1 <= center_id <= 500):
        raise ValueError("Center ID must be between 1 and 500")

    c_key = derive_center_key(f"CTR-{center_id:03d}", center_secret)
    wrapped_key = bytes(a ^ b for a, b in zip(reconstructed_paper_key[:32], c_key))
    header = struct.pack(">2sBHHBI32s", b"GP", 1, paper_id, center_id, trustee_mask & 0b11111, release_epoch, wrapped_key)
    tag = hmac.new(TRUSTEE_SIGNING_SECRET, header, hashlib.sha256).digest()
    payload = header + tag

    if len(payload) > 200:
        raise ValueError(f"Offline payload exceeded 200 bytes: {len(payload)}B")
    return payload


def verify_and_unwrap_offline_payload(payload: bytes, expected_center_id: int, center_secret: str) -> dict:
    if len(payload) > 200 or len(payload) != 76:
        raise ValueError(f"Invalid offline payload size: {len(payload)} bytes (max 200 bytes)")

    header, tag = payload[:44], payload[44:]
    expected_tag = hmac.new(TRUSTEE_SIGNING_SECRET, header, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Cryptographic signature verification failed on offline payload")

    magic, ver, paper_id, center_id, trustee_mask, release_epoch, wrapped_key = struct.unpack(">2sBHHBI32s", header)
    if magic != b"GP":
        raise ValueError("Invalid Ghost Paper packet header")
    if center_id != expected_center_id:
        raise ValueError(f"Center credential mismatch: packet is for CTR-{center_id:03d}, not CTR-{expected_center_id:03d}")

    approvals = bin(trustee_mask).count("1")
    if approvals < 3:
        raise ValueError(f"Insufficient trustee approvals ({approvals}/5; need >= 3)")

    c_key = derive_center_key(f"CTR-{center_id:03d}", center_secret)
    unwrapped_key = bytes(a ^ b for a, b in zip(wrapped_key, c_key))
    return {
        "valid": True,
        "paper_id": paper_id,
        "center_code": f"CTR-{center_id:03d}",
        "approvals_count": approvals,
        "trustee_mask": f"{trustee_mask:05b}",
        "release_epoch": release_epoch,
        "payload_bytes": len(payload),
        "reconstructed_key_bytes": unwrapped_key,
    }


# ---------------- DUAL-LAYER FORENSIC WATERMARKING ----------------
def _create_watermark_overlay(copy_id: str, recipient_label: str, timestamp: str, width: float, height: float) -> bytes:
    packet = io.BytesIO()
    c = canvas.Canvas(packet, pagesize=(width, height))
    c.saveState()
    c.setFillColor(Color(0.85, 0.1, 0.1, alpha=0.22))
    c.setFont("Helvetica-Bold", 19)
    c.translate(width / 2.0, height / 2.0)
    c.rotate(35)
    c.drawCentredString(0, 35, f"CONFIDENTIAL | COPY ID: {copy_id}")
    c.setFont("Helvetica-Bold", 11)
    c.drawCentredString(0, 8, f"ISSUED TO: {recipient_label} | {timestamp}")
    c.drawCentredString(0, -18, "GHOST PAPER FORENSIC TRACE ENABLED")
    c.restoreState()
    c.save()
    return packet.getvalue()


def apply_forensic_watermark(pdf_bytes: bytes, copy_id: str, recipient_label: str, timestamp: str) -> bytes:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        w = float(page.mediabox.width)
        h = float(page.mediabox.height)
        wm_bytes = _create_watermark_overlay(copy_id, recipient_label, timestamp, w, h)
        wm_page = PdfReader(io.BytesIO(wm_bytes)).pages[0]
        writer.add_page(page)
        writer.pages[-1].merge_page(wm_page)

    writer.add_metadata({
        "/GhostPaperTraceID": copy_id,
        "/RecipientEmail": recipient_label,
        "/IssuedTimestamp": timestamp,
    })
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def extract_trace_id(pdf_bytes: bytes) -> dict:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    meta = reader.metadata or {}
    trace_id = meta.get("/GhostPaperTraceID")
    if trace_id:
        return {"copy_id": str(trace_id).strip(), "method": "Hidden PDF Metadata (/GhostPaperTraceID)"}

    for idx, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        match = re.search(r"GP-[A-Z0-9]{4,12}", text)
        if match:
            return {"copy_id": match.group(0), "method": f"Visual Watermark Text Scan (Page {idx + 1})"}
    return {"copy_id": None, "method": "Unregistered / External File"}


def compute_log_hash(prev_hash: str, timestamp: str, actor: str, action: str, details: str) -> str:
    payload = f"{prev_hash}|{timestamp}|{actor}|{action}|{details}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
