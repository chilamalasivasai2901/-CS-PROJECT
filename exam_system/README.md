# Secure Online Examination System (FastAPI + SQLite + JWT)

Author: C. Siva Sai | Enrollment No.: 92400118519 | CSE AIML & Cyber Security

## Run
    python -m venv venv && venv\Scripts\activate      (Linux/Mac: source venv/bin/activate)
    pip install -r requirements.txt
    uvicorn main:app --reload
Open http://127.0.0.1:8000/docs, log in via POST /auth/login, then click "Authorize" and paste the token.

## Demo accounts (seeded on first run)
| Username | Password    | Role    |
|----------|-------------|---------|
| admin    | Admin@123   | admin   |
| siva     | Student@123 | student |
| ravi     | Student@456 | student |

## Test
    python test_api.py

## Security features
- bcrypt password hashing, JWT with expiry, role-based access (401 / 403)
- Pydantic validation (422), parameterized SQL only
- Questions shuffled per student; answer key never sent to client
- Server-side timer, late/duplicate submissions rejected, one attempt per student (UNIQUE)
- Append-only audit_logs (SQLite triggers block UPDATE/DELETE)
- Login lockout after 5 failed attempts in 5 minutes (HTTP 429)
- Set SECRET_KEY environment variable in production; serve behind HTTPS
