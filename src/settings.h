/* Persistent user settings (connections, display, external tools), stored as JSON in
 * %APPDATA%\Jix\settings.json. Portable C so it can be unit-tested anywhere. */
#ifndef SETTINGS_H
#define SETTINGS_H

#include <stddef.h>

#include "llm.h"

#define SETTINGS_TOOLS_MAX 4
#define ZOOM_MIN 60
#define ZOOM_MAX 250

/* An external program the user can launch from the Tools menu. `cmd` is a command line in
 * which {file} (open program), {code} (the shown code, exported to a temp file), {func} and
 * {addr} (selected function) are substituted. */
typedef struct {
    char name[32];
    char cmd[260];
} ExtTool;

typedef struct {
    char bridge_host[64];
    int bridge_port;
    int bridge_autostart;  /* launch the Ghidra bridge with the app (when nothing is listening yet) */
    char ghidra_dir[260];  /* "" = detect (GHIDRA_INSTALL_DIR, Downloads, C:\ghidra*, ...) */
    char python_cmd[260];  /* "" = <bridge folder>\.venv\Scripts\python.exe, else "python" */
    char bridge_dir[260];  /* "" = the folder holding bridge/ near the exe */
    char java_home[260];   /* "" = whatever Java is on PATH; else a JDK 21+ folder (the one setup downloaded) */
    int builtin_autostart; /* provider "Built-in model": start llama-server with the app and stop it with the app */
    char llama_server[260]; /* "" = find llama-server near jix.exe (runtime\llama) */
    char model_path[260];   /* "" = the first .gguf in runtime\models */
    int llama_gpu_layers;   /* layers on the GPU: 99 = all, 0 = CPU only */
    int llama_parallel;     /* concurrent requests the server handles (each gets context/parallel) */
    char llama_extra[160];  /* extra llama-server arguments, as typed */
    char last_root[520];   /* last program opened: reopened on the next start */
    char last_program[200];
    LlmConfig llm;
    int zoom_pct; /* UI scale, ZOOM_MIN..ZOOM_MAX percent */
    int line_numbers; /* gutter with line numbers in the code view */
    int highlight;    /* syntax colouring in the code view */
    int animations;   /* moving gradient, pulses and fades (View > Animations) */
    int agent_mode;          /* the AI pane sends messages to the tool-using agent */
    int agent_auto_approve;  /* let the AI rename/comment without asking each time */
    int agent_auto_safe;     /* apply comments and names for unnamed functions at once (undoable); ask for the rest */
    int agent_max_steps;     /* model turns per message, 1..50 */
    int agent_compact;       /* summarise the older conversation when it nears the context window */
    char reasoner_model[96]; /* "" = off; else a second model (same server) the agent consults for hard reasoning */
    ExtTool tools[SETTINGS_TOOLS_MAX];
} Settings;

void settings_defaults(Settings *s);
/* Missing file: defaults, returns 0. Unreadable/corrupt file: defaults, returns -1. Fields that
 * are absent or invalid keep their defaults, so a hand-edited file can't break start-up. */
int settings_load(Settings *s, const char *file);
int settings_save(const Settings *s, const char *file); /* 0 ok, -1 on I/O failure */
/* 0 if usable; otherwise -1 and a one-line reason in err (bad port, non-loopback host, ...). */
int settings_validate(const Settings *s, char *err, size_t n);

/* Expands {file} {code} {func} {addr} in `tmpl` into `out`. Values containing spaces are quoted.
 * Returns 0, or -1 if the result does not fit. Unknown {tokens} are left as written. */
int expand_tool_command(const char *tmpl, const char *file, const char *code, const char *func, const char *addr,
                        char *out, size_t n);

#endif
