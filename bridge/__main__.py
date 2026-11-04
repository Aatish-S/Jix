"""CLI entry point:  python -m bridge [path\\to\\driver.dll | --workspace DIR] [--port 9876]"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import signal
import sys
import threading
import warnings
from pathlib import Path

from .server import BridgeServer
from .workspace import ProgramManager

log = logging.getLogger("bridge")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="bridge", description="PyGhidra extraction bridge")
    ap.add_argument("binary", type=Path, nargs="?",
                    help="binary to open at start-up (its folder becomes the workspace)")
    ap.add_argument("--workspace", type=Path,
                    help="folder of binaries to start in (the UI can also open folders at runtime)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9876)
    ap.add_argument("--project-dir", type=Path, default=Path(".ghidra_projects"),
                    help="where Ghidra stores its project (analysis is reused on re-run)")
    ap.add_argument("--state-dir", type=Path, default=None,
                    help="where batch annotation keeps its resume files (default: <project-dir>/annotate)")
    ap.add_argument("--no-analyze", action="store_true", help="skip auto-analysis")
    ap.add_argument("--idle-timeout", type=float, default=300.0,
                    help="seconds before an idle client is disconnected")
    ap.add_argument("--allow-remote", action="store_true",
                    help="permit binding a non-loopback host (NOT recommended)")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap.parse_args(argv)


def make_opener(pyghidra, project_dir: Path, analyze: bool):
    """Build the ProgramManager opener: path -> (GhidraBackend, closer).

    pyghidra.open_program() keeps one transaction open for the whole life of the program and only commits it
    when the program is closed, so edits made during the session can neither be committed nor saved (a crash
    or kill loses them). It is therefore used only for the one-time import; the session itself runs on
    open_project()/consume_program(), where each edit is its own transaction and can be saved at once.
    """
    from .ghidra_backend import GhidraBackend

    def opener(path: Path):
        # One Ghidra project per file; the hash keeps same-named files in different folders apart.
        tag = hashlib.sha1(str(path).encode("utf-8", "surrogateescape")).hexdigest()[:8]
        name = f"{path.stem}-{tag}"
        project_path = project_dir / name  # the layout open_program() creates: <location>/<name>/<name>.gpr
        if not (project_path / f"{name}.gpr").exists():
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                with pyghidra.open_program(
                    str(path), project_location=str(project_dir), project_name=name, analyze=False
                ):
                    pass  # import only; closing it saves the program into the project

        project = pyghidra.open_project(project_path, name)
        try:
            program, consumer = pyghidra.consume_program(project, "/" + path.name)
        except BaseException:
            project.close()
            raise
        try:
            if analyze:
                from ghidra.program.util import GhidraProgramUtilities
                from ghidra.util.task import TaskMonitor

                if GhidraProgramUtilities.shouldAskToAnalyze(program):  # first open, or analysis was interrupted
                    pyghidra.analyze(program)
                    program.getDomainFile().save(TaskMonitor.DUMMY)
            backend = GhidraBackend(program)
        except BaseException:
            program.release(consumer)
            project.close()
            raise

        def closer() -> None:
            try:
                backend.close()
            finally:
                try:
                    program.release(consumer)
                finally:
                    project.close()

        return backend, closer

    return opener


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    if args.binary is not None and not args.binary.is_file():
        log.error("binary not found: %s", args.binary)
        return 2
    if args.workspace is not None and not args.workspace.is_dir():
        log.error("workspace folder not found: %s", args.workspace)
        return 2
    if not os.environ.get("GHIDRA_INSTALL_DIR"):
        log.error("GHIDRA_INSTALL_DIR is not set (point it at your Ghidra 11.x folder)")
        return 2

    import pyghidra  # heavy; imported late so --help works without it

    pyghidra.start()  # boots the JVM; must precede any ghidra.* import

    args.project_dir.mkdir(parents=True, exist_ok=True)
    state_dir = args.state_dir or (args.project_dir / "annotate")
    manager = ProgramManager(make_opener(pyghidra, args.project_dir, not args.no_analyze), state_dir=state_dir)
    if args.workspace is not None:
        manager.workspace_open({"path": str(args.workspace)})
    if args.binary is not None:
        log.info("opening %s (analysis can take minutes for large DLLs)", args.binary)
        try:
            manager.open_blocking(args.binary)
        except Exception as e:
            log.error("cannot open %s: %s", args.binary, e)
            return 1

    try:
        server = BridgeServer(
            (args.host, args.port),
            manager.methods(),
            idle_timeout=args.idle_timeout,
            allow_remote=args.allow_remote,
        )
    except (OSError, ValueError) as e:
        log.error("cannot start server: %s", e)
        manager.close()
        return 1

    stop = threading.Event()

    def _shutdown(*_):
        if not stop.is_set():
            stop.set()
            # shutdown() blocks until serve_forever exits, so call it off-thread
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    log.info("READY listening on %s:%d", *server.server_address[:2])
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        manager.close()
        log.info("bridge stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
