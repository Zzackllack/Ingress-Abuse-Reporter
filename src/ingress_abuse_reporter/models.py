from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class Observation:
    ip: str
    method: str
    path: str
    status: int
    timestamp: datetime


@dataclass(frozen=True, slots=True)
class Candidate:
    ip: str
    observed_at: int
    hits: int
    indicators: str
    preview: bool
    attempts: int
    scenario: str | None = None
    categories: tuple[int, ...] = (21,)
    http_details: str = ""
