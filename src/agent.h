/* The AI agent: lets the model call tools to inspect the open program (functions, code, callers,
 * strings, disassembly) and, with the user's approval, annotate it (rename, comment).
 *
 * The model talks to Ghidra only through this fixed tool set, each tool mapped to one bridge method:
 * it cannot run commands, read files or reach the network. Everything a tool returns comes from the
 * (untrusted) binary, so edits are validated here and require the user's approval unless the user
 * turned auto-approve on. Portable and UI-free: the host supplies callbacks and feeds events in.
 */
#ifndef AGENT_H
#define AGENT_H

#include <stddef.h>

#include "cJSON.h"
#include "llm.h"

#define AG_DEFAULT_MAX_STEPS 25 /* model turns per user message */
#define AG_RESULT_MAX 6000      /* characters of one tool result passed to the model */

typedef struct {
    const char *name;
    const char *description;
    const char *schema; /* JSON Schema of the arguments, as JSON text */
    int writes;         /* changes the program: needs approval */
} AgentTool;

size_t agent_tool_count(void);
const AgentTool *agent_tool_at(size_t i);
const AgentTool *agent_tool_find(const char *name);
cJSON *agent_tools_json(void); /* "tools" array for llm_start_tools (caller owns) */

/* Validates `args` and builds the bridge request: *method (static string) and *params (new object, caller
 * owns). On bad arguments returns -1 with a message written for the model to read and correct. */
int agent_prepare(const AgentTool *t, const cJSON *args, const char **method, cJSON **params, char *err, size_t n);
/* Bridge result -> compact text for the model (malloc'd). Untrusted strings are sanitised to one line. */
char *agent_format(const AgentTool *t, const cJSON *result);
/* One-line description of a call, for the chat log and the approval prompt. */
void agent_describe(const AgentTool *t, const cJSON *args, char *out, size_t n);

/* Tool calls some models write as text (<tool_call>{...}</tool_call> or a bare JSON object). Returns the
 * number found (<= max); each call's args is a new object owned by the caller. */
int agent_parse_text_calls(const char *text, LlmCall *calls, int max);
/* Shrinks the history to about `budget_chars` by stubbing out the oldest tool outputs. Never removes a
 * message, so assistant tool_calls always keep their matching results. */
void agent_trim_messages(cJSON *messages, size_t budget_chars);

/* ---- the loop ---- */

/* AG_COMPACT: the model is summarising the older history (events of the main client). AG_REASON: the second,
 * reasoning model is answering a consult_reasoner call (events of the reasoner client). */
typedef enum { AG_IDLE = 0, AG_MODEL, AG_TOOLS, AG_APPROVAL, AG_COMPACT, AG_REASON } AgState;

/* Where a piece of reasoning text came from (AgentHost.thinking). */
#define AG_THINK_MODEL 0
#define AG_THINK_REASONER 1
#define AG_THINK_SUMMARY 2

typedef struct {
    void *ud;
    /* Text for the chat pane (streamed model text, tool calls and results). */
    void (*log)(void *ud, const char *text);
    /* Reasoning text that is not part of the answer: a model's reasoning_content / thinking field, or what it wrote
     * between <think> and </think>. `source` is one of AG_THINK_*. Optional. */
    void (*thinking)(void *ud, const char *text, int source);
    /* Start a bridge request (`params` is consumed). Return 0 if started; the answer must come back through
     * agent_bridge_result / agent_bridge_error. Return -1 if it cannot be sent (e.g. not connected). */
    int (*exec)(void *ud, const char *call_id, const char *method, cJSON *params);
    /* Ask the user to approve an edit; the answer comes back through agent_approve. */
    void (*approve)(void *ud, const char *call_id, const char *summary);
    /* An edit went through: refresh names/code on screen. */
    void (*changed)(void *ud, const AgentTool *t, const cJSON *args, const cJSON *result);
    /* The run ended: "done", "error", "cancelled" or "step limit". */
    void (*finished)(void *ud, const char *reason);
} AgentHost;

typedef struct Agent Agent;

Agent *agent_create(LlmClient *llm, const AgentHost *host);
void agent_destroy(Agent *a);
void agent_reset(Agent *a); /* forget the conversation (new program, "new chat") */
void agent_set_options(Agent *a, int auto_approve, int max_steps);
/* "Safe" edits (a comment, or naming a function that still has a generated FUN_ name) are applied without asking;
 * each is recorded in the program's edit journal, so the user can undo it. Everything else still needs approval. */
void agent_set_auto_safe(Agent *a, int on);
/* A line describing what is open / selected; it is prepended to each user message. */
void agent_set_context(Agent *a, const char *text);
/* Sends a user message and runs until the model answers without tools. 0, or -1 if busy / not startable. */
int agent_send(Agent *a, const char *user_text);
/* A run that stopped at the step limit (or failed / was cancelled) can pick up where it left off: the step
 * counter starts again and the model gets the history as it is. */
int agent_can_continue(const Agent *a);
int agent_continue(Agent *a);
/* A second model that only reasons (no tools). When set, the tool-using model gets a consult_reasoner tool that
 * hands it the evidence gathered so far and returns the reasoner's answer. The host owns `reasoner` (its model
 * name and connection); pass NULL to turn the tool off. Poll it and feed its events to agent_on_reasoner_event. */
void agent_set_reasoner(Agent *a, LlmClient *reasoner);
/* Summarise the older part of a long conversation when it nears the context window (default on). */
void agent_set_compaction(Agent *a, int on);
int agent_compactions(const Agent *a); /* how many times the history was summarised */
AgState agent_state(const Agent *a);
/* 1 while the main LLM client's events belong to the agent (a model turn or a history summary). */
int agent_owns_llm(const Agent *a);
int agent_steps(const Agent *a);
/* Serial of the current model turn. Hosts put it in the bridge request tag next to the call id and ignore
 * answers whose serial is not the current one (a cancelled run's late replies must not reach a new call). */
unsigned agent_turn(const Agent *a);
const char *agent_pending_call(const Agent *a); /* id awaiting approval, or "" */
const char *agent_waiting_call(const Agent *a);  /* id of the tool request in flight, or "" */

void agent_on_llm_event(Agent *a, LlmEvent *ev); /* takes over ev->args of tool calls */
void agent_on_reasoner_event(Agent *a, LlmEvent *ev);
void agent_bridge_result(Agent *a, const char *call_id, const cJSON *result);
void agent_bridge_error(Agent *a, const char *call_id, const char *message);
void agent_approve(Agent *a, const char *call_id, int yes);
void agent_cancel(Agent *a);
const cJSON *agent_messages(const Agent *a); /* the conversation so far (for tests) */

#endif
