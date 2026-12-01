"""Pricing API with the application-level controls an auditor asks about:
authenticated requests, strict input validation, security headers, and
structured logs that never contain secrets or guest data.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import time
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, model_validator

from .pricing import PriceInput, recommend_price

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("pricing-api")

app = FastAPI(title="Pricing API (demo)", docs_url=None, redoc_url=None, openapi_url=None)


def _api_keys() -> list[str]:
    # Injected at runtime from AWS Secrets Manager (ECS secrets / External Secrets).
    # Comma-separated so keys can be rotated without downtime.
    raw = os.environ.get("PRICING_API_KEYS", "")
    return [k for k in raw.split(",") if k]


def require_api_key(x_api_key: str = Header(default="")) -> None:
    keys = _api_keys()
    given = x_api_key.encode()
    if not keys or not any(hmac.compare_digest(given, k.encode()) for k in keys):
        raise HTTPException(status_code=401, detail="unauthorized")


class PriceRequest(BaseModel):
    model_config = {"extra": "forbid"}

    hotel_id: str = Field(pattern=r"^[a-z0-9-]{3,40}$")
    base_price: float = Field(gt=0, le=10_000)
    occupancy: float = Field(ge=0, le=1)
    competitor_median: float = Field(gt=0, le=10_000)
    days_until_arrival: int = Field(ge=0, le=730)
    min_price: float = Field(gt=0, le=10_000)
    max_price: float = Field(gt=0, le=10_000)

    @model_validator(mode="after")
    def bounds(self) -> PriceRequest:
        if self.max_price < self.min_price:
            raise ValueError("max_price must be >= min_price")
        return self


@app.middleware("http")
async def security_and_logging(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    start = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Request-Id"] = request_id
    # Structured access log: no headers, no body, no client secrets.
    log.info(
        json.dumps(
            {
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - start) * 1000, 1),
            }
        )
    )
    return response


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/v1/price", dependencies=[Depends(require_api_key)])
def price(req: PriceRequest) -> dict:
    data = req.model_dump(exclude={"hotel_id"})
    return {"hotel_id": req.hotel_id, "recommended_price": recommend_price(PriceInput(**data))}
