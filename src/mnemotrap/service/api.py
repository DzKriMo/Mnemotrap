"""REST and WebSocket API for the dashboard.

There are no user accounts yet. The API must only be reachable from the
analyst's own machine, and it refuses requests for other host names and live
connections from other sites, so a web page cannot reach it through the browser.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from redis.asyncio import Redis
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.websockets import WebSocketDisconnect

from mnemotrap.service.settings import CHANNEL, Settings
from mnemotrap.service.store import Label, Store
from mnemotrap.service.traps import Decision, Mode

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class LabelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Label | None


class ModeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Decision


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_environment()
    store = Store(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store.open()
        app.state.redis = Redis.from_url(settings.redis_url)
        yield
        await app.state.redis.aclose()
        store.close()

    app = FastAPI(title="Mnemotrap", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))

    @app.middleware("http")
    async def add_security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        if not request.url.path.startswith("/docs"):
            response.headers.update(SECURITY_HEADERS)
        return response

    @app.get("/api/sessions")
    def sessions() -> list[dict[str, Any]]:
        return store.sessions()

    @app.get("/api/sessions/{session_id}")
    def session(session_id: str) -> dict[str, Any]:
        if found := store.session(session_id):
            return found
        raise HTTPException(404, "no such session")

    @app.put("/api/sessions/{session_id}/label", status_code=204)
    def label(session_id: str, request: LabelRequest) -> None:
        if not store.label(session_id, request.label):
            raise HTTPException(404, "no such session")

    @app.get("/api/trap")
    def trap() -> dict[str, Any]:
        traps = store.traps
        return {
            "mode": traps.mode(),
            "baits": traps.all(),
            "unbaited": traps.unbaited(),
            "log": traps.log(),
        }

    # PUT with a JSON body: a page from another site cannot send that without
    # asking first, and nobody answers such a question.
    @app.put("/api/trap/mode", status_code=204)
    def set_mode(request: ModeRequest) -> None:
        store.traps.set_mode(request.mode)

    @app.put("/api/trap/baits/{bait_id}", status_code=204)
    def decide(bait_id: str, request: DecisionRequest) -> None:
        if not store.traps.decide(bait_id, request.decision):
            raise HTTPException(409, "not possible in the current state of this bait")

    @app.get("/api/coverage")
    def coverage() -> list[dict[str, Any]]:
        return store.coverage()

    @app.websocket("/api/live")
    async def live(socket: WebSocket) -> None:
        """Send the ids of changed sessions. An empty list keeps the line open."""
        origin = urlsplit(socket.headers.get("origin", ""))
        if origin.netloc != socket.headers.get("host"):
            await socket.close(1008)
            return
        await socket.accept()
        async with socket.app.state.redis.pubsub() as updates:
            await updates.subscribe(CHANNEL)
            try:
                while True:
                    message = await updates.get_message(ignore_subscribe_messages=True, timeout=15)
                    text = message["data"].decode() if message else '{"sessions":[]}'
                    await socket.send_text(text)
            except (WebSocketDisconnect, RuntimeError):
                return

    if settings.dashboard:
        app.mount("/", StaticFiles(directory=settings.dashboard, html=True))
    return app
