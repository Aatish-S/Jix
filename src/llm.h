/* Local-LLM client: Ollama (/api/chat, NDJSON) or any OpenAI-compatible server such as
 * LM Studio (/v1/chat/completions, SSE), streaming with function calling.
 *
 * One request at a time, fully non-blocking: llm_start() queues the HTTP
 * request, llm_poll() is called each frame and yields events as NDJSON lines
 * arrive. The request is sent as HTTP/1.0 so the server answers with an
 * un-chunked, close-delimited stream; a chunked decoder is still included in
 * case a proxy or future server version insists on it.
 */
#ifndef LLM_H
#define LLM_H

#include "cJSON.h"
#include "mcp.h"
#include "netio.h"

typedef enum {
    LLM_EV_TOKEN = 1, /* streamed assistant text in .text */
    LLM_EV_THINKING,  /* reasoning tokens (reasoning_content / thinking field) in .text; not part of the answer */
    LLM_EV_TOOL_CALL, /* .tool_name + .args (caller owns args) */
    LLM_EV_DONE,
    LLM_EV_ERROR      /* .text holds the message */
} LlmEventType;

#define LLM_MAX_CALLS 8 /* tool calls honoured in a single model turn */

typedef struct {
    LlmEventType type;
    char *text;          /* malloc'd; free with llm_event_free */
    char tool_name[64];
    char call_id[64];    /* LLM_EV_TOOL_CALL: provider's id, or a synthesised "call_N" */
    cJSON *args;         /* LLM_EV_TOOL_CALL; owned by the event until freed */
    int from_fallback;   /* args recovered from plain text, not a native tool call */
    int truncated;       /* LLM_EV_DONE: the reply stopped at the max_tokens limit, not because the model finished */
} LlmEvent;

typedef enum {
    LLM_PROVIDER_OLLAMA = 0,   /* /api/chat, NDJSON stream */
    LLM_PROVIDER_LMSTUDIO,     /* LM Studio: OpenAI-compatible, default port 1234 */
    LLM_PROVIDER_CUSTOM,       /* any other OpenAI-compatible server (host/port/path set by the user) */
    LLM_PROVIDER_BUILTIN       /* llama.cpp's llama-server, started and stopped by Jix itself (OpenAI-compatible, default port 8088) */
} LlmProvider;

#define LLM_PROVIDER_COUNT 4

typedef struct {
    LlmProvider provider;
    char host[64];
    int port;
    char path[96];      /* request path, e.g. /api/chat or /v1/chat/completions */
    char api_key[128];  /* sent as "Authorization: Bearer" to OpenAI-compatible servers when set */
    char model[96];
    int num_ctx;
    int max_tokens; /* longest single reply, in tokens (0 = no limit): a model that never stops would run for half an hour */
    double temperature;
    int think; /* -1 = don't send the field, 0 = false, 1 = true */
    unsigned stall_timeout_ms; /* no bytes for this long => error (model load can be slow) */
} LlmConfig;

typedef struct LlmClient LlmClient;

void llm_config_defaults(LlmConfig *c);
const char *llm_provider_name(LlmProvider p);
int llm_provider_is_openai(LlmProvider p);
int llm_provider_default_port(LlmProvider p);
const char *llm_provider_default_path(LlmProvider p);
/* Switches provider; port/path that still hold the old provider's defaults follow the new one. */
void llm_config_set_provider(LlmConfig *c, LlmProvider p);
LlmClient *llm_create(const LlmConfig *cfg);
void llm_destroy(LlmClient *c);
LlmConfig *llm_config(LlmClient *c); /* mutable, e.g. to change the model between runs */

/* Starts a run. `messages` is consumed. `tool` may be NULL (free-form chat).
 * Returns 0, or -1 when busy / on failure (message in llm_last_error). */
int llm_start(LlmClient *c, cJSON *messages, const McpTool *tool);
/* Starts a run offering several tools (`tools` is an array of function-tool objects, consumed). The
 * model may answer with up to LLM_MAX_CALLS LLM_EV_TOOL_CALL events before LLM_EV_DONE. */
int llm_start_tools(LlmClient *c, cJSON *messages, cJSON *tools);
int llm_busy(const LlmClient *c);
void llm_cancel(LlmClient *c);
const char *llm_last_error(const LlmClient *c);

/* ---- conversation messages for a tool-using loop (shape depends on the provider) ---- */

typedef struct {
    char id[64];
    char name[64];
    cJSON *args; /* borrowed by llm_assistant_calls_message */
} LlmCall;

/* The assistant turn that requested `calls`: {role:assistant, content, tool_calls:[...]}. */
cJSON *llm_assistant_calls_message(LlmProvider p, const char *content, const LlmCall *calls, int n);
/* The result of one call, to be appended after that assistant message. */
cJSON *llm_tool_result_message(LlmProvider p, const char *call_id, const char *name, const char *content);

/* 1 and *ev filled when an event is ready; 0 otherwise. Never blocks. */
int llm_poll(LlmClient *c, LlmEvent *ev);
void llm_event_free(LlmEvent *ev);

#endif
