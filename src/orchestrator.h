/* Two-agent sequential orchestrator: Reasoner (AirLLM service) -> Coder (LM Studio).
 *
 *   pseudocode --POST /analyze--> Reasoner --JSON name/structure map-->
 *   (sanitised) --POST /v1/chat/completions--> Coder --> RefactorResult
 *
 * orch_run() is deliberately BLOCKING (libcurl easy interface, sequential stages so the
 * GPU is never double-booked). A Reasoner pass can take minutes to hours, so never call
 * it on the UI thread: run it on a worker thread and use `cancel` / `on_progress`.
 *
 * Only loopback http:// URLs are accepted, proxies and redirects are disabled.
 */
#ifndef ORCHESTRATOR_H
#define ORCHESTRATOR_H

#include <stddef.h>

#include "analysis.h"
#include "cJSON.h"

typedef enum {
    ORCH_OK = 0,
    ORCH_DEGRADED,                 /* success, but the Reasoner stage was skipped/failed (see reasoner_*) */
    ORCH_ERR_ARGS,
    ORCH_ERR_CANCELLED,
    ORCH_ERR_REASONER_UNREACHABLE, /* refused / connect timeout: service not running */
    ORCH_ERR_REASONER_TIMEOUT,     /* connected, but no complete reply within reasoner_timeout_s */
    ORCH_ERR_REASONER_BUSY,        /* HTTP 409: another analysis holds the GPU */
    ORCH_ERR_REASONER_HTTP,
    ORCH_ERR_REASONER_BAD_REPLY,
    ORCH_ERR_CODER_UNREACHABLE,
    ORCH_ERR_CODER_TIMEOUT,
    ORCH_ERR_CODER_HTTP,
    ORCH_ERR_CODER_BAD_REPLY,
    ORCH_ERR_INTERNAL
} OrchStatus;

typedef enum { ORCH_STAGE_REASONER = 1, ORCH_STAGE_CODER = 2 } OrchStage;

/* Called from inside the transfer about once per second. Runs on the caller's thread. */
typedef void (*OrchProgressFn)(OrchStage stage, double elapsed_s, void *user);

typedef struct {
    char reasoner_url[256]; /* e.g. http://127.0.0.1:8808/analyze */
    char coder_url[256];    /* e.g. http://127.0.0.1:1234/v1/chat/completions */
    char coder_model[96];   /* LM Studio model identifier (GET /v1/models) */

    long connect_timeout_s;   /* both stages */
    long reasoner_timeout_s;  /* total time for the Reasoner request: AirLLM is slow, size this to
                                 (measured seconds per token) x reasoner_max_new_tokens */
    long coder_timeout_s;
    int reasoner_max_new_tokens;
    int coder_max_tokens;
    double coder_temperature;
    size_t coder_code_budget; /* bytes of pseudocode sent to the Coder (context window guard) */

    int use_reasoner;                   /* 0: single-stage, Coder only */
    int fallback_without_reasoner;      /* on Reasoner failure continue Coder-only (result is DEGRADED) */
    int coder_json_schema;              /* request schema-constrained output (auto-retries without) */

    volatile int *cancel;               /* set non-zero from another thread to abort */
    OrchProgressFn on_progress;
    void *progress_user;
} OrchConfig;

typedef struct {
    OrchStatus status;
    char error[320];            /* human-readable, set when status >= ORCH_ERR_ARGS */

    RefactorResult refactor;    /* valid when status is OK or DEGRADED */
    cJSON *mapping;             /* sanitised Reasoner map actually given to the Coder (may be NULL) */

    OrchStatus reasoner_status; /* ORCH_OK, or why the Reasoner stage failed (DEGRADED case) */
    char reasoner_error[320];
    double reasoner_secs, coder_secs;
    double reasoner_tokens_per_s;
    char warnings[256];         /* non-fatal: truncated input, Coder hit max_tokens, ... */
} OrchResult;

void orch_config_defaults(OrchConfig *cfg);
int orch_global_init(void); /* curl_global_init; call once, before any threads. 0 on success */
void orch_global_cleanup(void);

OrchStatus orch_run(const OrchConfig *cfg, const char *func_name, const char *func_addr,
                    const char *pseudocode, OrchResult *out);
void orch_result_free(OrchResult *r);
const char *orch_status_name(OrchStatus s);

#endif
