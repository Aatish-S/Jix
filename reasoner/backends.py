"""Inference backends. The app only sees `Backend.generate`, so the pipeline can be
tested with MockBackend and no GPU."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field

from .schema import AnalyzeRequest, build_messages

log = logging.getLogger("reasoner.backend")


@dataclass
class Progress:
    """Live counters for GET /status; written from the generation thread."""
    state: str = "idle"  # idle | loading | generating
    started_at: float = 0.0
    new_tokens: int = 0
    max_new_tokens: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def snapshot(self) -> dict:
        with self.lock:
            el = time.monotonic() - self.started_at if self.started_at else 0.0
            return {"state": self.state, "elapsed_s": round(el, 1), "new_tokens": self.new_tokens,
                    "max_new_tokens": self.max_new_tokens}


@dataclass
class GenResult:
    text: str
    new_tokens: int
    load_s: float
    generate_s: float
    truncated_input: bool = False
    cancelled: bool = False


class Backend:
    model_id = "?"

    def generate(self, req: AnalyzeRequest, max_new_tokens: int, cancel: threading.Event,
                 progress: Progress) -> GenResult:  # pragma: no cover - interface
        raise NotImplementedError

    def prepare(self) -> None:
        """Download/split weights ahead of time (so the first request does not time out)."""


class MockBackend(Backend):
    """Canned analysis after `delay_s`; cancellable. For tests and UI work without a GPU."""

    model_id = "mock-reasoner"

    def __init__(self, delay_s: float = 0.0, reply: str | None = None):
        self.delay_s = delay_s
        self.reply = reply

    def generate(self, req, max_new_tokens, cancel, progress):
        t0 = time.monotonic()
        with progress.lock:
            progress.state, progress.started_at, progress.max_new_tokens = "generating", t0, max_new_tokens
        while time.monotonic() - t0 < self.delay_s:
            if cancel.wait(0.05):
                return GenResult("", 0, 0.0, time.monotonic() - t0, cancelled=True)
        text = self.reply if self.reply is not None else (
            '{"function_purpose": "Copies a caller-supplied name into an object field via a 64-byte stack buffer.",'
            ' "suggested_names": [{"original": "param_1", "suggested": "obj", "kind": "param", "confidence": 0.8,'
            ' "rationale": "dereferenced for state, field written at +0x10"},'
            ' {"original": "local_48", "suggested": "name_buf", "kind": "local", "confidence": 0.7, "rationale": "scratch buffer"},'
            ' {"original": "bad name!", "suggested": "x", "kind": "local"}],'
            ' "structural_notes": ["do/while loop copies param_2 into local_48 using <= param_3 (off-by-one)"],'
            ' "suspected_types": [{"symbol": "param_1", "suggested_type": "OBJ *", "rationale": "struct pointer"}],'
            ' "risks": ["strcpy of local_48 into object field is unbounded"]}')
        with progress.lock:
            progress.new_tokens = len(text.split())
        return GenResult(text, len(text.split()), 0.0, time.monotonic() - t0)


class _JsonDone:
    """Incremental detector for 'the top-level JSON object just closed'."""

    def __init__(self) -> None:
        self.depth, self.in_str, self.esc = 1, False, False  # prompt is pre-filled with '{'

    def feed(self, piece: str) -> bool:
        for ch in piece:
            if self.in_str:
                if self.esc:
                    self.esc = False
                elif ch == "\\":
                    self.esc = True
                elif ch == '"':
                    self.in_str = False
            elif ch == '"':
                self.in_str = True
            elif ch == "{":
                self.depth += 1
            elif ch == "}":
                self.depth -= 1
                if self.depth == 0:
                    return True
        return False


class AirLLMBackend(Backend):
    """Layer-by-layer inference from SSD (AirLLM). Slow by design: every generated
    token streams the *entire* model through the GPU once.

    NOTE: written against AirLLM's documented AutoModel API
    (`from_pretrained(..., compression=..., layer_shards_saving_path=...)`, HF-style
    `generate`). It has not been run against a specific airllm/transformers version here.
    """

    def __init__(self, model_id: str, compression: str | None = None, shards_path: str | None = None,
                 max_input_tokens: int = 3072):
        self.model_id = model_id
        self.compression = compression
        self.shards_path = shards_path
        self.max_input_tokens = max_input_tokens
        self._model = None
        self._load_lock = threading.Lock()

    def prepare(self) -> None:
        self._ensure_loaded()

    def _ensure_loaded(self):
        with self._load_lock:
            if self._model is None:
                from airllm import AutoModel  # heavy import (torch); deferred

                kwargs = {}
                if self.compression:
                    kwargs["compression"] = self.compression  # '4bit' | '8bit' (needs bitsandbytes)
                if self.shards_path:
                    kwargs["layer_shards_saving_path"] = self.shards_path
                log.info("loading %s (first run splits the checkpoint into per-layer shards on disk)", self.model_id)
                self._model = AutoModel.from_pretrained(self.model_id, **kwargs)
            return self._model

    def _fit_code(self, tok, req: AnalyzeRequest) -> tuple[str, bool]:
        budget = max(256, self.max_input_tokens - 700)  # leave room for the prompt scaffolding
        ids = tok(req.pseudocode, add_special_tokens=False)["input_ids"]
        if len(ids) <= budget:
            return req.pseudocode, False
        return tok.decode(ids[:budget]), True

    def generate(self, req, max_new_tokens, cancel, progress):
        import torch
        from transformers import StoppingCriteria, StoppingCriteriaList

        t_load = time.monotonic()
        with progress.lock:
            progress.state, progress.started_at, progress.max_new_tokens, progress.new_tokens = (
                "loading", t_load, max_new_tokens, 0)
        model = self._ensure_loaded()
        load_s = time.monotonic() - t_load
        tok = model.tokenizer

        code, truncated = self._fit_code(tok, req)
        messages = build_messages(req, code)
        try:
            prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        except Exception:  # base model without a chat template
            prompt = messages[0]["content"] + "\n\n" + messages[1]["content"] + "\n\nJSON:\n"
        prompt += "{"  # prefill: forces JSON and saves a few (very expensive) tokens

        input_ids = tok(prompt, return_tensors="pt", add_special_tokens=False)["input_ids"]
        n_in = input_ids.shape[1]
        done, tracker = threading.Event(), _JsonDone()

        class Stop(StoppingCriteria):
            def __call__(self, ids, scores, **kw):
                piece = tok.decode(ids[0, -1:], skip_special_tokens=True)
                with progress.lock:
                    progress.new_tokens = ids.shape[1] - n_in
                stop = cancel.is_set() or tracker.feed(piece)
                if stop:
                    done.set()
                return torch.full((ids.shape[0],), stop, dtype=torch.bool, device=ids.device)

        with progress.lock:
            progress.state = "generating"
        t0 = time.monotonic()
        device = getattr(model, "running_device", "cuda:0")
        out = model.generate(input_ids.to(device), max_new_tokens=max_new_tokens, do_sample=False, use_cache=True,
                             return_dict_in_generate=True, stopping_criteria=StoppingCriteriaList([Stop()]))
        gen_s = time.monotonic() - t0
        new_ids = out.sequences[0][n_in:]
        text = "{" + tok.decode(new_ids, skip_special_tokens=True)
        return GenResult(text, int(new_ids.shape[0]), load_s, gen_s, truncated_input=truncated,
                         cancelled=cancel.is_set())
