# Learning loop

Jix can remember what worked and collect the data to fine-tune on later. Nothing here changes
the C app or leaves the machine: a loopback proxy sits between Jix and the model server.

```
jix.exe  ->  127.0.0.1:1235  (learning.logging_proxy)  ->  LM Studio :1234 / Ollama /v1 / Colibri :8000
```

## 1. Log

```
py -m learning.logging_proxy --upstream-port 1234
```

In Jix: File > Settings > Connections > custom OpenAI-compatible server, host `127.0.0.1`,
port `1235`, path `/v1/chat/completions`. The model list ("Test connection") passes through.

Every request appends a line to `%APPDATA%\Jix\learning\sessions\YYYY-MM-DD.jsonl` (override with
`JIX_LEARN_DIR` or `--dir`): the new messages (your request, tool results), the model's reply
(text, reasoning, tool calls), timing and status. A conversation is recognised by its first user
message; a shorter history starts a new session.

## 2. Judge

```
py -m learning.session_log list
py -m learning.session_log show SESSION
py -m learning.session_log rate SESSION good      # or bad
```

Without a rating a session is `success` when the last tool call worked and the model ended
normally, `failure` when the last tool call failed, otherwise `unknown`. Tool results that start
with `Error` or are JSON with `error` / `isError` count as failures. A rating always wins.

## 3. Remember

```
py -m learning.session_log ingest            # sessions rated good -> experience store
py -m learning.session_log ingest --auto     # also the automatic successes
py -m learning.logging_proxy --upstream-port 1234 --inject 2
```

`--inject N` appends the N best matches from the store to the system message of the first request
of each conversation. Matching is TF-IDF over the request text (hex addresses count as one token),
standard library only. The log keeps the original messages, not the injected notes.

## 4. Fine-tuning data

```
py -m learning.session_log export dpo_source.jsonl
```

Writes one entry per judged tool call in the schema `learning.dataset_prep.DatasetPrep` reads. A
DPO pair is a failed call followed by a later successful call to the same tool in the same session:
`prompt` is your request, `chosen` the call that worked, `rejected` the one that failed. A session
with no failure or no success gives no pair. The training step (`LoRATrainer`) is not covered: it
needs `peft`, `trl` and `torch`, which are not installed by default.

## Notes

- `bridge/rag_experience_buffer.py` is not used: none of its three back ends runs as written
  (the scikit-learn fallback never fits its vectorizer, the FAISS path has an undefined variable,
  the Chroma call passes `metadata=` instead of `metadatas=`). `learning/experience_store.py`
  replaces it.
- Tests: `py tests\test_learning.py` (fake model server, no Jix, Ghidra or GPU).
