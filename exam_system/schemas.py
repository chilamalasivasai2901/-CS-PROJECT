"""Pydantic models: strict request/response contracts."""
from typing import Literal

from pydantic import BaseModel, Field

Option = Literal["A", "B", "C", "D"]


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class QuestionOut(BaseModel):          # note: no correct answer is ever sent
    id: int
    text: str
    options: dict[str, str]


class StartResponse(BaseModel):
    attempt_id: int
    exam_title: str
    deadline: str
    seconds_remaining: int
    questions: list[QuestionOut]


class AnswerIn(BaseModel):
    question_id: int
    selected_option: Option


class SubmitRequest(BaseModel):
    answers: list[AnswerIn] = Field(..., max_length=200)


class EventRequest(BaseModel):
    event_type: Literal["tab_switch", "window_blur", "copy", "paste",
                        "fullscreen_exit", "right_click"]
    detail: str | None = Field(None, max_length=200)


class ResultResponse(BaseModel):
    attempt_id: int
    username: str
    exam_title: str
    score: int
    total: int
    submitted_at: str


class AuditEntry(BaseModel):
    event_type: str
    detail: str | None
    created_at: str
