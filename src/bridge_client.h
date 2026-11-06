/* Client for the PyGhidra bridge (Component 1): non-blocking, id-correlated,
 * auto-reconnecting. Drive it by calling bridge_poll() every frame. */
#ifndef BRIDGE_CLIENT_H
#define BRIDGE_CLIENT_H

#include "jsonrpc.h"
#include "netio.h"

typedef enum {
    BR_REQ_INFO = 1,
    BR_REQ_LIST,
    BR_REQ_DECOMPILE,
    BR_REQ_WS_OPEN,    /* workspace_open: set the workspace folder */
    BR_REQ_WS_LIST,    /* workspace_list: files under the folder */
    BR_REQ_WS_STATUS,  /* workspace_status: root / program / load state */
    BR_REQ_WS_PROGRAM, /* workspace_open_program / workspace_close_program */
    BR_REQ_AGENT,      /* a tool call made by the AI agent; tag = "<turn>:<call id>" */
    BR_REQ_NOTES,      /* notes_list, for the Notes window */
    BR_REQ_JOURNAL,    /* journal_list; tag "undo-last" = then undo the newest edit */
    BR_REQ_UNDO,       /* journal_undo */
    BR_REQ_NOTE_DEL,   /* note_delete */
    BR_REQ_REPORT,     /* report: Markdown to save */
    BR_REQ_ACTION,     /* a context-menu action; tag = "<action>:<address>" */
    BR_REQ_TOOL,       /* tool_call from the Analyze menu; tag = the title to show; the answer is ready-made text */
    BR_REQ_ANNOTATE,   /* annotate_start / annotate_status / annotate_stop; tag = start | status | stop */
    BR_REQ_OVERVIEW,   /* overview: the one-screen summary of the open program; tag = the program name */
    BR_REQ_GRAPH,      /* function_refs for the call-graph window; tag = "callers:<addr>" or "callees:<addr>" */
    BR_REQ_MAP,        /* a map_* call of the code map panel (mapview.c); tag = "m<seq>" */
    BR_REQ_ACTIVITY,   /* agent_activity_list / agent_activity_clear: what an outside agent does through the MCP server; tag = list | clear */
    BR_REQ_PING        /* keepalive: the bridge closes a connection that stays silent for its idle timeout */
} BrKind;
typedef enum { BR_EV_CONNECTED = 1, BR_EV_DISCONNECTED, BR_EV_RESPONSE } BrEventType;

#define BR_MAX_PENDING 64
#define BR_REQUEST_TIMEOUT_MS 180000u /* > bridge's own 60 s decompile timeout + queueing */
#define BR_RECONNECT_MS 2000u

typedef struct {
    int id;
    BrKind kind;
    char tag[96];
    uint64_t sent_ms;
} BrPending;

typedef struct {
    BrEventType type;
    int id;
    BrKind kind;
    char tag[96];
    char msg[200];     /* DISCONNECTED reason / synthetic error text */
    JrResponse resp;   /* RESPONSE only; release with bridge_event_free */
} BrEvent;

typedef struct {
    char host[64];
    int port;
    NbConn conn;
    int announced_open;
    uint64_t last_sent_ms; /* when we last sent anything (any request counts as activity for the bridge) */
    char last_err[160]; /* why the last connect attempt failed, for the status bar */
    uint64_t next_try_ms;
    int next_id;
    BrPending pending[BR_MAX_PENDING];
    int n_pending;
} BridgeClient;

void bridge_init(BridgeClient *b, const char *host, int port);
void bridge_shutdown(BridgeClient *b);
int bridge_is_connected(const BridgeClient *b);
/* Returns the request id, or -1 if not connected / queue full. `params` is consumed. */
int bridge_request(BridgeClient *b, BrKind kind, const char *method, cJSON *params, const char *tag);
/* Returns 1 and fills *ev when an event is available; 0 otherwise. Never blocks. */
int bridge_poll(BridgeClient *b, BrEvent *ev);
void bridge_event_free(BrEvent *ev);
/* Call every frame: sends a ping once nothing has been sent for `interval_ms`, so an idle but open connection is
 * not closed by the bridge's idle timeout (a request that arrives while it reconnects would fail). 1 if it pinged. */
int bridge_keepalive(BridgeClient *b, unsigned interval_ms);

#endif
