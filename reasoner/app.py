"""FastAPI app for the Reasoner. One analysis at a time: the GPU is a single shared
resource, so a second request gets HTTP 409 instead of queueing for hours."""

from __future__ import annotations

import asyncio
import logging
import threading

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from .backends import Backend, Progress
from .schema import AnalyzeRequest, AnalyzeResponse, ReasonerMap, Timings, parse_model_output

log = logging.getLogger("reasoner.app")


def create_app(backend: Backend, default_max_new_tokens: int = 700) -> FastAPI:
    app = FastAPI(title="Reasoner (AirLLM)", version="0.1.0")
    progress = Progress()
    busy = threading.Lock()
    current_cancel: dict[str, threading.Event | None] = {"ev": None}

    @app.get("/health")
    def health():
        return {"ok": True, "model": backend.model_id, **progress.snapshot()}

    @app.get("/status")
    def status():
        return progress.snapshot()

    @app.post("/cancel")
    def cancel():
        ev = current_cancel["ev"]
        if ev is None:
            return {"cancelled": False}
        ev.set()  # takes effect after the current token (one full layer sweep for AirLLM)
        return {"cancelled": True}

    @app.post("/analyze", response_model=AnalyzeResponse)
    async def analyze(req: AnalyzeRequest, request: Request):
        if not busy.acquire(blocking=False):
            raise HTTPException(409, "reasoner is busy with another analysis")
        ev = threading.Event()
        current_cancel["ev"] = ev
        max_new = req.max_new_tokens or default_max_new_tokens

        async def watch_disconnect():
            # If the C client times out and hangs up, stop burning GPU time.
            while not ev.is_set():
                if await request.is_disconnected():
                    log.warning("client disconnected; cancelling generation")
                    ev.set()
                    return
                await asyncio.sleep(1.0)

        watcher = asyncio.create_task(watch_disconnect())
        try:
            try:
                res = await run_in_threadpool(backend.generate, req, max_new, ev, progress)
            except HTTPException:
                raise
            except Exception as e:  # model load failure, CUDA OOM, ...
                log.exception("generation failed")
                raise HTTPException(500, f"{type(e).__name__}: {e}") from e

            m, err = parse_model_output(res.text)
            if res.cancelled:
                status_, m = "cancelled", m or ReasonerMap()
            elif m is None:
                log.warning("unparseable model output: %s", err)
                status_, m = "partial", ReasonerMap()
            else:
                status_ = "ok"
            tps = res.new_tokens / res.generate_s if res.generate_s > 0 else 0.0
            log.info("analysis %s: %d tokens in %.1fs (%.3f tok/s, load %.1fs)", status_, res.new_tokens,
                     res.generate_s, tps, res.load_s)
            return AnalyzeResponse(
                status=status_, map=m, raw_text=res.text[:4000] if status_ != "ok" else None,
                model=backend.model_id, truncated_input=res.truncated_input,
                timings=Timings(load_s=round(res.load_s, 2), generate_s=round(res.generate_s, 2),
                                new_tokens=res.new_tokens, tokens_per_s=round(tps, 4)))
        finally:
            watcher.cancel()
            current_cancel["ev"] = None
            with progress.lock:
                progress.state = "idle"
            busy.release()

    return app
