/* Starts and supervises the Ghidra bridge (python -m bridge) as a hidden child process, so the
 * app can keep Ghidra ready without a terminal. Discovery, command-line building and error
 * diagnosis are portable (and unit-tested); launching is Win32. The child lives in a job object:
 * if Jix exits or crashes, Windows kills the bridge and the JVM with it. */
#ifndef BRIDGE_PROC_H
#define BRIDGE_PROC_H

#include <stddef.h>
#include <stdint.h>

typedef enum { BP_IDLE = 0, BP_RUNNING, BP_EXITED } BpState;

typedef struct {
    BpState state;
    unsigned long exit_code;
    char log_path[520];
    char err[480]; /* start failure, or the log tail plus a hint after an exit */
    void *process; /* HANDLE */
    void *job;     /* HANDLE */
    uint64_t started_ms;
    const char *what;                        /* set after bp_start to rename the process in messages; NULL = "The Ghidra bridge" */
    const char *(*diagnose)(const char *);   /* likewise, for the fix-it hint; NULL = bp_diagnose */
} BridgeProc;

/* ---- discovery (portable) ---- */

/* 1 if `dir` is a Ghidra install (contains Ghidra/application.properties). */
int bp_looks_like_ghidra(const char *dir);
/* Picks the Ghidra folder: `configured`, else $GHIDRA_INSTALL_DIR, else common download/install
 * locations (Windows), looking one folder deeper for double-extracted zips. 1 on success. */
int bp_find_ghidra(const char *configured, char *out, size_t n);
/* Folder that contains bridge/__main__.py: `configured`, else the exe folder or up to two parents. */
int bp_find_bridge_root(const char *exe_dir, const char *configured, char *out, size_t n);
/* `configured`, else <bridge_root>/.venv/Scripts/python.exe (or bin/python) when present, else "python". */
void bp_find_python(const char *configured, const char *bridge_root, char *out, size_t n);
/* "<python> -m bridge --host H --port P --project-dir D"; paths are quoted. 0, or -1 if it does not fit. */
int bp_build_command(const char *python, const char *host, int port, const char *project_dir, char *out, size_t n);

/* ---- diagnosis (portable) ---- */

/* Last few meaningful lines of a log (JVM "WARNING:" noise and blanks skipped), joined with " | ". */
void bp_log_tail(const char *log_path, char *out, size_t n);
/* A fix-it hint for a known failure found in `text` (log tail), or "" if unrecognised. */
const char *bp_diagnose(const char *text);

/* ---- process control (Windows; no-ops returning -1 elsewhere) ---- */

/* Launches `cmdline` hidden, with stdout+stderr appended to a fresh `log_path`. `env_name` (may be NULL)
 * is set in the child's environment. 0 on success; on failure -1 and a message in err. */
int bp_start(BridgeProc *p, const char *cmdline, const char *workdir, const char *log_path, const char *env_name,
             const char *env_value, char *err, size_t n);
/* Notices when the child has exited (state -> BP_EXITED, err = log tail + hint). Call every frame. */
void bp_poll(BridgeProc *p);
int bp_running(const BridgeProc *p);
void bp_stop(BridgeProc *p); /* kills the bridge and anything it spawned; safe to call twice */

#endif
