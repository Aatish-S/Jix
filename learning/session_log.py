"""Turns the proxy's request log into sessions with an outcome, and the outcome
into the two things the learning loop needs: remembered solutions
(experience_store.py) and the session_log.jsonl that dataset_prep.py reads.

    py -m learning.session_log list
    py -m learning.session_log show SESSION
    py -m learning.session_log rate SESSION good|bad
    py -m learning.session_log ingest            # good sessions -> experience store
    py -m learning.session_log export OUT.jsonl  # attempts, for dataset_prep

Outcome of a session: an explicit rating wins. Without one, it is "success" when
the last tool call worked and the model ended its answer normally, "failure" when
the last tool call failed, and "unknown" otherwise (no tool calls, cut off).
`ingest` and `export` use rated-good sessions only, plus the automatic successes
with --auto.
"""
import argparse
import glob
import json
import os
import sys
from dataclasses import dataclass, field

from .experience_store import ExperienceStore
from .sessions import first_user_text, is_error_result, learn_dir, message_text, sessions_dir


@dataclass
class Session:
    id: str
    intent: str
    started: str
    attempts: list = field(default_factory=list)      # {name, arguments, result, ok, ts}
    final_answer: str = ""
    clean_end: bool = False
    turns: int = 0
    model: str = ""


def load_turns(directory=None):
    turns = []
    for path in sorted(glob.glob(os.path.join(directory or sessions_dir(), "*.jsonl"))):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and record.get("session_id") is not None:
                    turns.append(record)
    return turns


def build_sessions(turns):
    grouped = {}
    for turn in turns:
        grouped.setdefault(turn["session_id"], []).append(turn)
    sessions = {}
    for session_id, items in grouped.items():
        items.sort(key=lambda t: (t.get("turn", 0), t.get("ts", "")))
        first = items[0]
        results = {}
        for item in items:
            for message in item.get("new_messages") or []:
                if message.get("role") == "tool":
                    results[message.get("tool_call_id")] = message_text(message)
        session = Session(id=session_id, intent=first_user_text(first.get("new_messages") or []),
                          started=first.get("ts", ""), turns=len(items),
                          model=next((i.get("model") for i in items if i.get("model")), "") or "")
        for item in items:
            for call in ((item.get("response") or {}).get("tool_calls") or []):
                text = results.get(call.get("id"))
                try:
                    arguments = json.loads(call.get("arguments") or "{}")
                except ValueError:
                    arguments = {"_raw": call.get("arguments")}
                session.attempts.append({"name": call.get("name", ""), "arguments": arguments, "result": text,
                                         "ok": None if text is None else not is_error_result(text),
                                         "ts": item.get("ts", "")})
        last = items[-1]
        reply = last.get("response") or {}
        session.final_answer = "" if reply.get("tool_calls") else (reply.get("content") or "")
        session.clean_end = (reply.get("finish_reason") == "stop" and not reply.get("tool_calls")
                             and not last.get("error"))
        sessions[session_id] = session
    return sessions


def auto_status(session):
    judged = [a for a in session.attempts if a["ok"] is not None]
    if not judged:
        return "unknown"
    if not judged[-1]["ok"]:
        return "failure"
    return "success" if session.clean_end else "unknown"


def ratings_path(directory=None):
    return os.path.join(directory or learn_dir(), "ratings.json")


def load_ratings(directory=None):
    try:
        with open(ratings_path(directory), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_rating(session_id, verdict, directory=None):
    ratings = load_ratings(directory)
    ratings[session_id] = verdict
    path = ratings_path(directory)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(ratings, handle, indent=1)


def status_of(session, ratings):
    verdict = ratings.get(session.id)
    if verdict == "good":
        return "success"
    if verdict == "bad":
        return "failure"
    return auto_status(session)


def solution_text(session):
    """What worked, in a few lines for the model: the tool calls that succeeded."""
    steps = []
    for attempt in session.attempts:
        if attempt["ok"]:
            steps.append(f"{attempt['name']}({json.dumps(attempt['arguments'], ensure_ascii=False)[:300]})")
    text = "; ".join(steps[-6:])
    if session.final_answer:
        text += f" -> {session.final_answer.strip()[:400]}"
    return text.strip()


def usable(session, ratings, include_auto):
    verdict = ratings.get(session.id)
    if verdict == "bad":
        return False
    return verdict == "good" or (include_auto and auto_status(session) == "success")


def ingest(store, sessions, ratings, include_auto=False):
    added = 0
    for session in sessions.values():
        if usable(session, ratings, include_auto) and session.intent and solution_text(session):
            if store.add(session.intent, solution_text(session), session_id=session.id,
                         meta={"model": session.model}):
                added += 1
    return added


def dataset_entries(sessions, ratings, include_auto=False):
    """One entry per judged tool call, in the schema dataset_prep.DatasetPrep reads."""
    entries = []
    for session in sessions.values():
        if not usable(session, ratings, include_auto):
            continue
        for attempt in session.attempts:
            if attempt["ok"] is None:
                continue
            call = json.dumps({"name": attempt["name"], "arguments": attempt["arguments"]}, ensure_ascii=False)
            entries.append({"session_id": session.id, "timestamp": attempt["ts"],
                            "status": "success" if attempt["ok"] else "failure",
                            "user_intent": session.intent,
                            "params": {"tool": attempt["name"], "arguments": attempt["arguments"]},
                            "final_code": call,
                            "stdout": attempt["result"] if attempt["ok"] else "",
                            "stderr": "" if attempt["ok"] else attempt["result"]})
    return entries


def main(argv=None):
    parser = argparse.ArgumentParser(prog="learning.session_log", description=__doc__.split("\n\n")[0])
    parser.add_argument("--dir", help=f"learning folder (default {learn_dir()})")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    show = commands.add_parser("show")
    show.add_argument("session")
    rate = commands.add_parser("rate")
    rate.add_argument("session")
    rate.add_argument("verdict", choices=("good", "bad"))
    for name in ("ingest", "export"):
        sub = commands.add_parser(name)
        sub.add_argument("--auto", action="store_true", help="also use sessions that succeeded without a rating")
        if name == "export":
            sub.add_argument("out")
    args = parser.parse_args(argv)
    base = args.dir or learn_dir()
    sessions = build_sessions(load_turns(os.path.join(base, "sessions")))
    ratings = load_ratings(base)
    if args.command == "list":
        for session in sorted(sessions.values(), key=lambda s: s.started):
            print(f"{session.id}  {status_of(session, ratings):8} rated={ratings.get(session.id, '-'):4} "
                  f"turns={session.turns:2} tools={len(session.attempts):2}  {session.intent[:60]!r}")
        print(f"{len(sessions)} sessions")
    elif args.command == "show":
        session = sessions.get(args.session)
        if not session:
            print("no such session", file=sys.stderr)
            return 1
        print(f"{session.id}  model={session.model}  status={status_of(session, ratings)}\nrequest: {session.intent}")
        for attempt in session.attempts:
            mark = {True: "ok ", False: "ERR", None: "?  "}[attempt["ok"]]
            print(f"  [{mark}] {attempt['name']} {json.dumps(attempt['arguments'], ensure_ascii=False)[:120]}")
        print(f"answer: {session.final_answer[:500]}")
    elif args.command == "rate":
        if args.session not in sessions:
            print("no such session", file=sys.stderr)
            return 1
        save_rating(args.session, args.verdict, base)
        print(f"{args.session} rated {args.verdict}")
    elif args.command == "ingest":
        added = ingest(ExperienceStore(os.path.join(base, "experience.jsonl")), sessions, ratings, args.auto)
        print(f"{added} solved sessions added to the experience store")
    elif args.command == "export":
        entries = dataset_entries(sessions, ratings, args.auto)
        with open(args.out, "w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        print(f"{len(entries)} entries written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
