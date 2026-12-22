from typing import Optional

from pydantic import BaseModel, Field


class UrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)


class QrRequest(BaseModel):
    payload: str = Field(min_length=1, max_length=8192)


class MessageRequest(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


class AssistantRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    scan_id: Optional[int] = None
