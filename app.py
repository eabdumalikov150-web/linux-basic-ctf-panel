import hashlib
import hmac
import os
from flask import Flask, jsonify, render_template, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))

# Server-side secret salt for deterministic, per-student dynamic flag generation.
# Set CTF_SECRET_KEY in the VM environment before starting the exam.
CTF_SECRET_KEY = os.environ.get("CTF_SECRET_KEY", "change-this-secret-in-vm").encode("utf-8")

CHALLENGES = [
    {
        "id": 1,
        "title": "1-Challenge: Linux Basic & Steganografiya",
        "category": "Linux / Stego",
        "description": "VM ichidagi fayl tizimi va media metama'lumotlarini tahlil qilib, birinchi dinamik flagni toping.",
    },
    {
        "id": 2,
        "title": "2-Challenge: Tarmoq Tahlili & OSINT",
        "category": "Network / OSINT",
        "description": "Lokal tarmoq xostlarini va trafik yozuvini tahlil qilish orqali ikkinchi flagni aniqlang.",
    },
    {
        "id": 3,
        "title": "3-Challenge: Web Autentifikatsiya Tahlili",
        "category": "Web Security",
        "description": "Lokal web-ilova autentifikatsiya mexanizmini tahlil qilib, uchinchi flagni qo'lga kiriting.",
    },
]


def generate_student_flag(student_name: str, challenge_id: int) -> str:
    """Derives a unique, deterministic flag per student and challenge using HMAC-SHA256."""
    normalized = " ".join(student_name.strip().lower().split())
    message = f"{normalized}:challenge:{challenge_id}".encode("utf-8")
    digest = hmac.new(CTF_SECRET_KEY, message, hashlib.sha256).hexdigest()[:12]
    return f"CTF{{{digest}}}"


@app.route("/")
def index():
    return render_template("index.html", challenges=CHALLENGES)


@app.route("/api/start", methods=["POST"])
def start_exam():
    data = request.get_json(silent=True) or {}
    first_name = (data.get("first_name") or "").strip()
    last_name = (data.get("last_name") or "").strip()

    if not first_name or not last_name:
        return jsonify({"ok": False, "error": "Ism va familiyani to'liq kiriting."}), 400

    full_name = f"{first_name} {last_name}"
    session["student_name"] = full_name
    session.setdefault("solved", [])

    return jsonify({
        "ok": True,
        "student_name": full_name,
        "solved": session["solved"],
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/api/status", methods=["GET"])
def get_status():
    return jsonify({
        "student_name": session.get("student_name"),
        "solved": session.get("solved", []),
    })


@app.route("/api/verify", methods=["POST"])
def verify_flag():
    student_name = session.get("student_name")
    if not student_name:
        return jsonify({"ok": False, "error": "Avval ism va familiyangizni kiriting."}), 403

    data = request.get_json(silent=True) or {}
    challenge_id = data.get("challenge_id")
    submitted_flag = (data.get("flag") or "").strip()

    valid_ids = {c["id"] for c in CHALLENGES}
    if challenge_id not in valid_ids:
        return jsonify({"ok": False, "error": "Noto'g'ri challenge ID."}), 400

    expected_flag = generate_student_flag(student_name, challenge_id)
    if hmac.compare_digest(submitted_flag, expected_flag):
        solved = set(session.get("solved", []))
        solved.add(challenge_id)
        session["solved"] = sorted(solved)
        return jsonify({
            "ok": True,
            "message": f"{challenge_id}-challenge ishlandi!",
            "solved": session["solved"],
        })

    return jsonify({"ok": False, "error": "Flag noto'g'ri. Qayta urinib ko'ring."}), 400


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
