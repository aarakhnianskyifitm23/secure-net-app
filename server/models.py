"""Схеми запитів і відповідей (Pydantic): базова перевірка вхідних даних."""
from typing import Optional

from pydantic import BaseModel, Field


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=72)   # обмеження bcrypt
    otp: Optional[str] = Field(default=None, max_length=16)


class OtpIn(BaseModel):
    code: str = Field(min_length=1, max_length=16)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
