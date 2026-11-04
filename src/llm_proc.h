/* The built-in model server: llama.cpp's llama-server, started and stopped by Jix like the Ghidra bridge, so that a model is
 * ready as soon as the window is. Discovery, the command line and failure diagnosis are portable (and unit-tested); the process
 * itself is launched with bridge_proc's bp_start (Win32). */
#ifndef LLM_PROC_H
#define LLM_PROC_H

#include <stddef.h>

/* Looks for `name` (an exact file name, or ".gguf" for any file with that ending) in `root` and up to `depth` folders below it.
 * 1 and the path in `out` when found. */
int lp_find_file(const char *root, const char *name, int depth, char *out, size_t n);
/* The folder setup installs into: <exe_dir>/runtime, <exe_dir>/../runtime, <exe_dir>/../../runtime, else <data_dir>/runtime. */
int lp_find_runtime(const char *exe_dir, const char *data_dir, char *out, size_t n);
/* `configured` if it is a file, else llama-server(.exe) under <runtime>/llama. */
int lp_find_server(const char *configured, const char *runtime, char *out, size_t n);
/* `configured` if it is a file, else the first .gguf under <runtime>/models. */
int lp_find_model(const char *configured, const char *runtime, char *out, size_t n);
/* The command line: paths are quoted; `ctx` is the context each request gets, so the server is given ctx * parallel in total.
 * Always loopback. `extra` is appended as typed. 0, or -1 if it does not fit. */
int lp_build_command(const char *server, const char *model, int port, int gpu_layers, int ctx, int parallel, const char *alias,
                     const char *extra, char *out, size_t n);
/* A fix-it hint for a failure found in the server's log, or "". */
const char *lp_diagnose(const char *log_text);

#endif
