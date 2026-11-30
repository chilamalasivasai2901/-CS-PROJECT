"""Quick end-to-end test:  python test_api.py"""
import os
if os.path.exists("exam.db"):
    os.remove("exam.db")

from fastapi.testclient import TestClient
from main import app

with TestClient(app) as c:
    def login(u, p):
        r = c.post("/auth/login", json={"username": u, "password": p})
        return r, {"Authorization": f"Bearer {r.json().get('access_token', '')}"}

    assert login("siva", "wrong")[0].status_code == 401
    assert c.get("/exams/1/start").status_code == 401                       # no token
    r, stu = login("siva", "Student@123"); assert r.status_code == 200
    _, adm = login("admin", "Admin@123")

    assert c.get("/exams/1/start", headers=adm).status_code == 403           # admin can't sit exam
    start = c.get("/exams/1/start", headers=stu).json()
    assert "correct_option" not in str(start)                                # no answer key leaked
    print("questions served:", len(start["questions"]))

    assert c.post("/exams/1/events", headers=stu, json={"event_type": "tab_switch"}).status_code == 201
    assert c.post("/exams/1/events", headers=stu, json={"event_type": "hack"}).status_code == 422

    answers = [{"question_id": q["id"], "selected_option": "A"} for q in start["questions"]]
    res = c.post("/exams/1/submit", headers=stu, json={"answers": answers})
    assert res.status_code == 200, res.text
    print("result:", res.json())
    assert c.post("/exams/1/submit", headers=stu, json={"answers": answers}).status_code == 409
    assert c.get("/exams/1/start", headers=stu).status_code == 409

    aid = res.json()["attempt_id"]
    _, other = login("ravi", "Student@456")
    assert c.get(f"/results/{aid}", headers=other).status_code == 403        # can't read others' result
    assert c.get(f"/admin/audit/{aid}", headers=stu).status_code == 403
    print("audit:", [e["event_type"] for e in c.get(f"/admin/audit/{aid}", headers=adm).json()])
print("ALL TESTS PASSED")
