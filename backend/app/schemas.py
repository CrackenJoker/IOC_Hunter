from pydantic import BaseModel, Field
from typing import Literal

class IndicatorCreate(BaseModel):
    indicator_type: Literal["domain", "ipv4", "ipv6", "email", "url", "hash"]
    indicator_value: str = Field(min_length=3, max_length=2048)
    source_name: str = Field(min_length=2, max_length=120)
    observed_at: str
    threat_type: str = "unknown"
    confidence: int = Field(default=0, ge=0, le=100)
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    report_count: int = Field(default=1, ge=1)
    notes: str | None = None
