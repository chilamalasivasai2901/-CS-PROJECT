"""Secure Online Examination System - FastAPI routes.

Run:  uvicorn main:app --reload     then open http://127.0.0.1:8000/docs
"""
import json
import random
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import Depends, FastAPI, HTTPException, status

from auth import create_token, get_current_user, require_admin, verify_password
from database import get_db, init_db, log_event, utcnow
from schemas import (AuditEntry, EventRequest, LoginRequest, QuestionOut,
                     ResultResponse, StartResponse, SubmitRequest, TokenResponse)

GRACE_SECONDS = 5                      # network-delay tolerance on submit
MAX_FAILED_LOGINS, LOCK_SECONDS = 5, 300
_failed: dict[str, list[float]] = defaultdict(list)   # username -> failure timestamps


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Secure Online Examination System", lifespan=lifespan)


def _load_attempt(db, attempt_id: int, user):
    row = db.execute("SELECT * FROM attempts WHERE id = ?", (attempt_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Attempt not found")
    if row["user_id"] != user["id"] and user["role"] != "admin":
        raise HTTPException(403, "Not your attempt")
    return row


# ---------------------------------------------------------------- auth
@app.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, db=Depends(get_db)):
    now = time.time()
    _failed[body.username] = [t for t in _failed[body.username] if now - t < LOCK_SECONDS]
    if len(_failed[body.username]) >= MAX_FAILED_LOGINS:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Too many failed attempts. Try again later.")

    user = db.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
    if user is None or not verify_password(body.password, user["password_hash"]):
        _failed[body.username].append(now)
        log_event(db, user["id"] if user else None, "login_failed", body.username)
        db.commit()                     # keep the log even though we raise
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")

    _failed.pop(body.username, None)
    log_event(db, user["id"], "login_ok")
    return TokenResponse(access_token=create_token(user["id"], user["role"]), role=user["role"])


# ---------------------------------------------------------------- exam
@app.get("/exams/{exam_id}/start", response_model=StartResponse)
def start_exam(exam_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    if user["role"] != "student":
        raise HTTPException(403, "Only students can take exams")
    exam = db.execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if exam is None:
        raise HTTPException(404, "Exam not found")

    now = utcnow()
    opens, closes = datetime.fromisoformat(exam["start_time"]), datetime.fromisoformat(exam["end_time"])
    if not opens <= now <= closes:
        raise HTTPException(403, "Exam is not open right now")

    attempt = db.execute("SELECT * FROM attempts WHERE user_id = ? AND exam_id = ?",
                         (user["id"], exam_id)).fetchone()
    if attempt is None:
        ids = [r["id"] for r in db.execute("SELECT id FROM questions WHERE exam_id = ?", (exam_id,))]
        random.shuffle(ids)                                  # unique order per student
        deadline = min(now + timedelta(minutes=exam["duration_minutes"]), closes)
        cur = db.execute(
            "INSERT INTO attempts (user_id, exam_id, started_at, deadline, question_order) "
            "VALUES (?, ?, ?, ?, ?)",
            (user["id"], exam_id, now.isoformat(), deadline.isoformat(), json.dumps(ids)))
        attempt = db.execute("SELECT * FROM attempts WHERE id = ?", (cur.lastrowid,)).fetchone()
        log_event(db, user["id"], "exam_started", attempt_id=attempt["id"])
    elif attempt["submitted_at"]:
        raise HTTPException(409, "You have already submitted this exam")

    deadline = datetime.fromisoformat(attempt["deadline"])
    remaining = int((deadline - now).total_seconds())
    if remaining <= 0:
        raise HTTPException(403, "Your exam time has ended")

    questions = []
    for qid in json.loads(attempt["question_order"]):
        q = db.execute("SELECT * FROM questions WHERE id = ?", (qid,)).fetchone()
        questions.append(QuestionOut(id=q["id"], text=q["text"], options={
            "A": q["option_a"], "B": q["option_b"], "C": q["option_c"], "D": q["option_d"]}))
    return StartResponse(attempt_id=attempt["id"], exam_title=exam["title"],
                         deadline=attempt["deadline"], seconds_remaining=remaining,
                         questions=questions)


@app.post("/exams/{exam_id}/submit", response_model=ResultResponse)
def submit_exam(exam_id: int, body: SubmitRequest, user=Depends(get_current_user), db=Depends(get_db)):
    attempt = db.execute("SELECT * FROM attempts WHERE user_id = ? AND exam_id = ?",
                         (user["id"], exam_id)).fetchone()
    if attempt is None:
        raise HTTPException(404, "You have not started this exam")
    if attempt["submitted_at"]:
        raise HTTPException(409, "Already submitted")

    now = utcnow()
    if now > datetime.fromisoformat(attempt["deadline"]) + timedelta(seconds=GRACE_SECONDS):
        log_event(db, user["id"], "late_submit_rejected", attempt_id=attempt["id"])
        db.commit()
        raise HTTPException(403, "Time is over; submission rejected")

    valid_ids = set(json.loads(attempt["question_order"]))
    chosen = {}
    for a in body.answers:
        if a.question_id not in valid_ids:
            raise HTTPException(422, f"Question {a.question_id} is not part of this exam")
        chosen[a.question_id] = a.selected_option

    score = 0
    for qid, opt in chosen.items():
        db.execute("INSERT INTO answers (attempt_id, question_id, selected_option) VALUES (?, ?, ?)",
                   (attempt["id"], qid, opt))
        correct = db.execute("SELECT correct_option FROM questions WHERE id = ?", (qid,)).fetchone()[0]
        score += opt == correct

    db.execute("UPDATE attempts SET submitted_at = ?, score = ? WHERE id = ?",
               (now.isoformat(), score, attempt["id"]))
    log_event(db, user["id"], "exam_submitted", f"score={score}", attempt["id"])
    exam = db.execute("SELECT title FROM exams WHERE id = ?", (exam_id,)).fetchone()
    return ResultResponse(attempt_id=attempt["id"], username=user["username"], exam_title=exam["title"],
                          score=score, total=len(valid_ids), submitted_at=now.isoformat())


@app.post("/exams/{exam_id}/events", status_code=status.HTTP_201_CREATED)
def report_event(exam_id: int, body: EventRequest, user=Depends(get_current_user), db=Depends(get_db)):
    attempt = db.execute("SELECT * FROM attempts WHERE user_id = ? AND exam_id = ?",
                         (user["id"], exam_id)).fetchone()
    if attempt is None or attempt["submitted_at"]:
        raise HTTPException(404, "No active attempt")
    log_event(db, user["id"], body.event_type, body.detail, attempt["id"])
    return {"logged": body.event_type}


# ---------------------------------------------------------------- results & audit
@app.get("/results/{attempt_id}", response_model=ResultResponse)
def get_result(attempt_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    a = _load_attempt(db, attempt_id, user)
    if a["submitted_at"] is None:
        raise HTTPException(409, "Exam not submitted yet")
    row = db.execute("SELECT u.username, e.title, (SELECT COUNT(*) FROM questions WHERE exam_id = e.id) AS total "
                     "FROM users u, exams e WHERE u.id = ? AND e.id = ?", (a["user_id"], a["exam_id"])).fetchone()
    return ResultResponse(attempt_id=a["id"], username=row["username"], exam_title=row["title"],
                          score=a["score"], total=row["total"], submitted_at=a["submitted_at"])


@app.get("/admin/audit/{attempt_id}", response_model=list[AuditEntry])
def audit_trail(attempt_id: int, admin=Depends(require_admin), db=Depends(get_db)):
    rows = db.execute("SELECT event_type, detail, created_at FROM audit_logs "
                      "WHERE attempt_id = ? ORDER BY id", (attempt_id,)).fetchall()
    return [AuditEntry(**dict(r)) for r in rows]
