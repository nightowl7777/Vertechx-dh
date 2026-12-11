import os
import sys
from collections import Counter

if os.path.exists("ghost_paper.db"):
    os.remove("ghost_paper.db")

from backend.main import (
    SessionLocal,
    ExamCenter,
    QuestionBankItem,
    assemble_constrained_paper,
    render_paper_pdf,
)
from backend.security import (
    generate_paper_aes_key,
    encrypt_with_key,
    decrypt_with_key,
    split_secret_3_of_5,
    reconstruct_secret_from_shares,
    sign_trustee_share_release,
    verify_trustee_share_release,
    compute_sha256,
    build_offline_release_payload,
    verify_and_unwrap_offline_payload,
    apply_forensic_watermark,
    extract_trace_id,
)


def run_verification_loop(max_rounds: int = 5):
    for attempt in range(1, max_rounds + 1):
        print(f"\n=== VERIFICATION ROUND {attempt}/{max_rounds} ===")
        db = SessionLocal()
        try:
            total_centers = db.query(ExamCenter).count()
            offline_centers = db.query(ExamCenter).filter(ExamCenter.is_offline == True).count()
            assert total_centers == 500 and offline_centers == 100
            print(f"[PASS] Condition 1: {total_centers} centers, {offline_centers} offline (20.0%)")

            items = db.query(QuestionBankItem).all()
            assert len(items) == 3000
            assert len(Counter(q.topic_id for q in items)) == 10
            setters = Counter(q.setter_id for q in items)
            assert len(setters) == 40 and all(v == 75 for v in setters.values())
            print("[PASS] Condition 2: 3,000 questions, 10 topics, 40 setters x 75 items each")

            paper_qs = assemble_constrained_paper(db)
            assert len(paper_qs) == 90 and sum(q.marks for q in paper_qs) == 90
            assert all(Counter(q.topic_id for q in paper_qs)[t] == 9 for t in range(10))
            assert max(Counter(q.setter_id for q in paper_qs).values()) <= 6
            print("[PASS] Condition 3: 90 Qs, 9/topic, 90 marks, max <= 6 Qs/setter")

            # Verify 3-of-5 Shamir Threshold Cryptography + Hash Binding
            pdf = render_paper_pdf("Threshold Crypto Exam", "22CS52", paper_qs)
            sha_orig = compute_sha256(pdf)
            aes_key = generate_paper_aes_key()
            enc_pdf = encrypt_with_key(pdf, aes_key)
            shares = split_secret_3_of_5(aes_key)

            # 2 shares must fail
            try:
                reconstruct_secret_from_shares({2: shares[2], 4: shares[4]})
                raise AssertionError("2 shares should have failed!")
            except ValueError:
                pass

            # Any 3 shares (e.g., 2, 4, 5) reconstruct exact key
            rec_key = reconstruct_secret_from_shares({2: shares[2], 4: shares[4], 5: shares[5]})
            assert rec_key == aes_key
            assert decrypt_with_key(enc_pdf, rec_key) == pdf

            # Tamper invalidation check
            sig2 = sign_trustee_share_release(2, shares[2], sha_orig, "22CS52")
            assert verify_trustee_share_release(2, shares[2], sha_orig, "22CS52", sig2)
            assert not verify_trustee_share_release(2, shares[2], compute_sha256(pdf + b"X"), "22CS52", sig2)
            print("[PASS] Threshold Crypto (3-of-5 Shamir GF(257)) + Hash-Bound Tamper Invalidation")

            # Offline payload <= 200B
            offline_ctr = db.query(ExamCenter).filter(ExamCenter.is_offline == True).first()
            payload = build_offline_release_payload(1, offline_ctr.id, 0b11010, 1733817600, rec_key, offline_ctr.credential_secret)
            assert len(payload) <= 200
            unwrapped = verify_and_unwrap_offline_payload(payload, offline_ctr.id, offline_ctr.credential_secret)
            assert unwrapped["valid"] and unwrapped["reconstructed_key_bytes"] == aes_key
            print(f"[PASS] Condition 4 & 5: {offline_ctr.center_code} offline payload = {len(payload)} bytes (<= 200B)")

            # Watermark + trace
            wm_pdf = apply_forensic_watermark(pdf, "GP-TEST0001", offline_ctr.center_code, "2026-12-10 UTC")
            trace = extract_trace_id(wm_pdf)
            assert trace["copy_id"] == "GP-TEST0001"
            print(f"[PASS] Forensic Watermark & Trace: {trace['copy_id']} via {trace['method']}")

            print("\nALL THRESHOLD CRYPTOGRAPHY & FIXED CONDITIONS VERIFIED!")
            return True
        except Exception as exc:
            print(f"[ERROR DETECTED] {exc} — retrying...")
        finally:
            db.close()
    sys.exit(1)


if __name__ == "__main__":
    run_verification_loop()
