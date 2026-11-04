"""The bridge-side home of batch annotation: start, poll and stop one background run on the open program.

The Jix window, MCP clients and scripts all use the same four methods (annotate_start / annotate_status / annotate_stop /
annotation_queue). The model server is described in the request (it must be on this machine), so the bridge itself needs no
model settings.
"""

from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Any

from . import protocol as P
from .autoannotate import AnnotateConfig, AnnotateJob, next_batch
from .llm_client import LlmClient, LlmConfig, LlmError

LLM_FIELDS = {"model": str, "dialect": str, "host": str, "port": int, "path": str, "api_key": str, "num_ctx": int,
              "timeout_s": float, "temperature": float, "max_tokens": int, "think": bool}
BUSY = -32005
NOT_READY = -32004


def llm_from_params(raw: Any) -> LlmClient:
    if not isinstance(raw, dict):
        raise P.BridgeError(P.INVALID_PARAMS, "'llm' must be an object: {model, dialect, host, port, ...}")
    kw: dict = {}
    for k, v in raw.items():
        typ = LLM_FIELDS.get(k)
        if typ is None:
            continue
        try:
            kw[k] = (v.strip().lower() in ("1", "true", "yes") if isinstance(v, str) else bool(v)) if typ is bool else typ(v)
        except (TypeError, ValueError):
            raise P.BridgeError(P.INVALID_PARAMS, f"llm.{k} has the wrong type")
    kw.setdefault("model", "")
    kw["retries"] = 2
    try:
        return LlmClient(LlmConfig(**kw))  # validates: loopback host, known dialect, a model name
    except ValueError as e:
        raise P.BridgeError(P.INVALID_PARAMS, str(e))


class _GuardedCaller:
    """Calls the open program, but refuses once a different program has been opened (a run must never edit the wrong one)."""

    def __init__(self, manager: Any, program: str):
        self.manager, self.program = manager, program

    def call(self, method: str, params: dict) -> Any:
        if self.manager.current_program() != self.program:
            raise P.BridgeError(NOT_READY, "the program was closed or replaced while annotating")
        return self.manager.delegate(method)(params)


class AnnotateService:
    def __init__(self, manager: Any, state_dir: Path | None = None):
        self.manager = manager
        self.state_dir = state_dir
        self._lock = threading.Lock()
        self._job: AnnotateJob | None = None

    def methods(self) -> dict:
        return {"annotate_start": self.start, "annotate_status": self.status, "annotate_stop": self.stop,
                "annotation_queue": self.queue}

    # -- RPC --------------------------------------------------------------------------------------------------------

    def start(self, params: dict) -> dict:
        program = self.manager.current_program()
        if program is None:
            raise P.BridgeError(NOT_READY, "no program is open")
        with self._lock:  # cheap check first: a second start while one is running must not wait on a network probe
            if self._job is not None and self._job.running:
                raise P.BridgeError(BUSY, "an annotation run is already in progress; stop it first")
        llm = llm_from_params(params.get("llm"))
        try:
            llm.check_reachable()  # fail now with a clear message instead of failing every function one by one
        except LlmError as e:
            raise P.BridgeError(NOT_READY, str(e))
        opts = params.get("options") or {}
        if not isinstance(opts, dict):
            raise P.BridgeError(P.INVALID_PARAMS, "'options' must be an object")
        cfg = AnnotateConfig.from_params(opts)
        if params.get("resume") and self.state_dir is not None:
            tag = hashlib.sha1(program.encode("utf-8", "surrogateescape")).hexdigest()[:12]
            cfg.state_path = str(self.state_dir / f"annotate-{tag}.json")
        with self._lock:
            if self._job is not None and self._job.running:
                raise P.BridgeError(BUSY, "an annotation run is already in progress; stop it first")
            self._job = AnnotateJob(_GuardedCaller(self.manager, program), llm, cfg, program_name=program)
            self._job.start()
        return {"started": True, "program": program, "dry_run": not cfg.apply, "resume": bool(cfg.state_path)}

    def status(self, params: dict) -> dict:
        with self._lock:
            job = self._job
        if job is None:
            return {"state": "idle"}
        last = P.int_param(params, "last", 10, 0, 200)
        return job.status(with_results=bool(params.get("results")), last=last)

    def stop(self, params: dict) -> dict:
        with self._lock:
            job = self._job
        if job is None or not job.running:
            return {"stopped": False, "state": "idle"}
        job.stop()
        return {"stopped": True, **job.status(last=0)}

    def queue(self, params: dict) -> dict:
        count = P.int_param(params, "count", 5, 1, 25)
        min_size = P.int_param(params, "min_size", 16, 0, 1 << 20)
        return next_batch(_GuardedCaller(self.manager, self._require_program()), count, min_size, bool(params.get("include_named")))

    # -- lifecycle ----------------------------------------------------------------------------------------------------

    def _require_program(self) -> str:
        program = self.manager.current_program()
        if program is None:
            raise P.BridgeError(NOT_READY, "no program is open")
        return program

    def cancel(self) -> None:
        """Ask a running job to stop without waiting (used when the program is about to be replaced)."""
        with self._lock:
            job = self._job
        if job is not None and job.running:
            job.cancel.set()

    def shutdown(self) -> None:
        with self._lock:
            job = self._job
        if job is not None and job.running:
            job.stop()
