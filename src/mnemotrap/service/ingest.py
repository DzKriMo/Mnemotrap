"""Receives raw Wazuh events from Fluent Bit and appends them to the stream.

Fluent Bit has no output for Redis Streams, so it posts JSON lines here. The
events are only checked for shape. Everything else is the worker's job.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from redis.asyncio import Redis

from mnemotrap.service.settings import STREAM, Settings

RETAINED = 2_000_000
"""Events kept in the stream, about a week of lab use. The worker rebuilds its
state from them after a restart."""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_environment()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.redis = Redis.from_url(settings.redis_url)
        yield
        await app.state.redis.aclose()

    app = FastAPI(title="Mnemotrap ingest", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.post("/events", status_code=204)
    async def receive(request: Request) -> None:
        try:
            records = [json.loads(line) for line in (await request.body()).splitlines() if line]
            lines = [record["log"] for record in records]
        except (ValueError, KeyError, TypeError) as error:
            raise HTTPException(400, "expected JSON lines with a 'log' field") from error
        async with request.app.state.redis.pipeline(transaction=True) as batch:
            for line in lines:
                batch.xadd(STREAM, {"event": line}, maxlen=RETAINED, approximate=True)
            await batch.execute()

    return app
