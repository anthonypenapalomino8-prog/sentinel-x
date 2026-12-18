"""Structured JSON logging, request correlation IDs and safe error responses."""
import json
import logging
import re
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

access_log = logging.getLogger("sentinelx.access")
error_log = logging.getLogger("sentinelx.error")
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        data.update(getattr(record, "ctx", {}))
        if record.exc_info:
            data["exception"] = self.formatException(record.exc_info)
        return json.dumps(data, default=str)


def configure_logging() -> None:
    root = logging.getLogger("sentinelx")
    if not root.handlers:
        h = logging.StreamHandler()
        h.setFormatter(JsonFormatter())
        root.addHandler(h)
        root.setLevel(logging.INFO)
        root.propagate = False


def install(app: FastAPI) -> None:
    configure_logging()

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        rid = incoming if _SAFE_ID.match(incoming) else uuid.uuid4().hex  # never echo arbitrary client input into logs/headers
        request.state.request_id = rid
        start = time.monotonic()
        resp = await call_next(request)
        route = request.scope.get("route")
        access_log.info("request", extra={"ctx": {"request_id": rid, "method": request.method, "path": getattr(route, "path", request.url.path),
                                                  "status": resp.status_code, "duration_ms": int((time.monotonic() - start) * 1000)}})
        resp.headers["X-Request-ID"] = rid
        return resp

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        rid = getattr(request.state, "request_id", uuid.uuid4().hex)
        error_log.error("unhandled exception", exc_info=exc, extra={"ctx": {"request_id": rid, "method": request.method, "path": request.url.path}})
        # The client gets a correlation id, never a stack trace or internal detail.
        return JSONResponse({"detail": "Internal server error", "request_id": rid}, status_code=500, headers={"X-Request-ID": rid})
