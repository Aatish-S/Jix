/* One-shot, non-blocking connection tests for the settings page: ask a model server for its
 * model list (Ollama /api/tags, OpenAI-compatible /v1/models) or ping the Ghidra bridge.
 * Drive with probe_poll() every frame; never blocks. */
#ifndef PROBE_H
#define PROBE_H

#include <stdint.h>

#include "llm.h"
#include "netio.h"

#define PROBE_MODELS_MAX 64
#define PROBE_TIMEOUT_MS 6000u

typedef enum { PROBE_IDLE = 0, PROBE_RUNNING, PROBE_DONE } ProbeState;

typedef struct {
    NbConn conn;
    ProbeState state;
    int bridge; /* 1: ping the bridge, 0: list models */
    LlmProvider provider;
    uint64_t started_ms;
    int ok;
    int reported; /* probe_poll already returned 1 for this run */
    char message[200];                      /* result for the status line */
    char models[PROBE_MODELS_MAX][96];      /* ids reported by the server */
    int nmodels;
} Probe;

/* Starts a model-list request against cfg's server. Cancels any probe in flight. */
void probe_start_models(Probe *p, const LlmConfig *cfg);
void probe_start_bridge(Probe *p, const char *host, int port);
/* Returns 1 exactly once, when the probe has finished (p->ok / p->message / p->models are set). */
int probe_poll(Probe *p);
void probe_cancel(Probe *p);

/* Models endpoint for a chat path: "/v1/chat/completions" -> "/v1/models". Exposed for tests. */
void probe_models_path(const LlmConfig *cfg, char *out, size_t n);

#endif
