/* Code map, the part of Jix that talks to the bridge: the map tree, search, the selected item's details, the
 * summary-writing options and their progress. No drawing and no windows here (mapui.h draws it), so everything in
 * this file can be tested with a fake bridge.
 *
 * It drives itself: mv_poll() is called every frame; it asks for the map's status, loads a saved map, fetches the
 * tree a page at a time, runs the debounced search and keeps the job progress current. Answers come back through
 * mv_on_response(). Requests carry a short tag ("m<seq>") and the context needed to place the answer lives in a table
 * here, because a request tag is too short to hold a long item id. */
#ifndef MAPVIEW_H
#define MAPVIEW_H

#include <stdint.h>

#include "cJSON.h"
#include "jsonrpc.h"
#include "llm.h"

#define MV_ID 160
#define MV_REFS 12   /* callers and callees shown for one function */
#define MV_HITS 60   /* search results shown */
#define MV_CTX 64
#define MV_REVEAL_MAX 40
#define MV_PAGE 200  /* children fetched per request */

typedef enum { MV_UNKNOWN, MV_IDLE, MV_BUILDING, MV_READY, MV_ERROR } MvState;
typedef enum { MVK_DIR, MVK_FILE, MVK_FUNC, MVK_IMPORT, MVK_MORE } MvKind;

typedef struct {
    char id[MV_ID];
    char name[96];
    char path[120];
    char addr[24];       /* functions: "0x401000" */
    char role[24];
    char summary[144];
    MvKind kind;
    unsigned size;
    int depth;           /* tree rows only */
    int children;        /* folders and classes: how many */
    int fetched, total;  /* tree rows: children loaded so far / on the bridge */
    unsigned char expanded, loading, library, stale, unverified, has_summary;
} MvRow;

typedef struct {
    char id[MV_ID];
    char name[80];
    char addr[24];
    unsigned char library;
} MvRef;

typedef struct {
    int valid;
    MvRow row;
    char parent[MV_ID];
    char summary[640];
    char model[64];
    MvRef callers[MV_REFS], callees[MV_REFS];
    int ncallers, ncallees, caller_total, callee_total, children_total;
} MvDetail;

typedef struct {
    char state[16];      /* idle | running | done | stopped | error */
    int running, total, done, failed, skipped, unverified, elapsed;
    double eta;          /* seconds, or -1 when not known yet */
    char current[120];
    char message[240];
} MvJob;

typedef struct {
    int valid;           /* the numbers match the options on screen */
    int inflight;
    unsigned rev;
    int to_write, up_to_date, dirs, files, symbols, project;
    double estimate_s;
    int ngroups;         /* the biggest vendor-level folders in what would be written */
    struct { char name[48]; int count; } group[5];
    int group_count;     /* how many folders there are in all */
    int generated;       /* generated functions in scope that are never summarised */
    int retries;         /* "unclear" summaries that get one more try */
    char error[160];
} MvPlan;

/* What the "Write summaries" window sends. */
#define MV_K_FUNCS 1
#define MV_K_CLASSES 2
#define MV_K_FOLDERS 4
#define MV_K_OVERVIEW 8
typedef enum { MV_SCOPE_SELECTED, MV_SCOPE_APP, MV_SCOPE_ALL } MvScope;
typedef struct {
    MvScope scope;
    int kinds;           /* MV_K_* mask */
    int limit;           /* 0 = no limit */
    int force;           /* rewrite summaries that already exist */
} MvOpts;

typedef enum {
    MVR_STATUS = 1, MVR_BUILD, MVR_CHILDREN, MVR_REFRESH, MVR_NODE, MVR_FIND, MVR_PLAN, MVR_SUMMARIZE, MVR_JOB, MVR_STOP,
    MVR_EXPORT, MVR_PIN, MVR_PATH, MVR_CODELINE
} MvReq;

typedef struct {
    unsigned seq;        /* 0 = free */
    MvReq kind;
    char id[MV_ID];
    int offset;
    unsigned aux;
} MvCtx;

typedef int (*MvSendFn)(void *user, const char *method, cJSON *params, const char *tag);

typedef struct MapView {
    MvSendFn send;
    void *send_user;
    int active;                  /* a program is open and the bridge is connected */
    uint64_t now;                /* set by mv_poll */

    /* the map itself */
    MvState state;
    char error[240];
    char built_at[40], tree_built_at[40];
    char program[96];
    int from_cache, saved, stale_names, auto_tried;
    int progress_done, progress_total;
    int functions, classes, folders, imports, calls, library_functions;
    int summaries, targets, to_write;
    int status_inflight;
    uint64_t status_at;

    /* tree */
    MvRow *rows;
    int nrows, cap;
    int tree_requested;
    int scroll_row;              /* -1, or a row the view should bring into sight (the view clears it) */
    char sel_id[MV_ID];
    unsigned sel_rev;
    MvDetail detail;

    /* search */
    char search[64], search_sent[64];
    uint64_t search_at;
    unsigned search_rev;
    MvRow hits[MV_HITS];
    int nhits, hits_total, searching;

    /* showing an item: open its folders one request at a time */
    struct {
        int active, waiting, tries, n, pos;
        struct { char id[MV_ID]; int index; } step[MV_REVEAL_MAX];
    } reveal;

    /* summaries */
    MvOpts opts;
    unsigned opts_rev;
    uint64_t plan_at;
    MvPlan plan;
    MvJob job;
    int job_inflight;
    uint64_t job_at;
    int refresh_after_job;

    /* the one-line summary above the decompiled code */
    char code_addr[24];
    char code_summary[320], code_id[MV_ID];
    int code_stale, code_unverified, code_in_map;
    unsigned code_rev;

    char msg[240];               /* last notice or error, for the pane */
    char open_path[520];         /* an exported map.html the app should open */
    int open_ready;

    MvCtx ctx[MV_CTX];
    unsigned next_seq;
} MapView;

void mv_init(MapView *mv);
void mv_free(MapView *mv);
/* Forget everything that belongs to one program (the options and the search text stay). */
void mv_reset(MapView *mv);
void mv_attach_bridge(MapView *mv, void *bridge_client);   /* BridgeClient*: requests go out as BR_REQ_MAP */
void mv_set_active(MapView *mv, int active);                /* resets when this changes */

void mv_poll(MapView *mv, uint64_t now_ms);
int mv_busy(const MapView *mv);   /* something is waiting on a timer or an answer: keep redrawing */
void mv_on_response(MapView *mv, const char *tag, const JrResponse *resp);

/* Actions. */
void mv_build(MapView *mv, int force);
void mv_toggle(MapView *mv, int row);        /* open or close a folder or class; load more for a "more" row */
void mv_select(MapView *mv, const char *id); /* ask for the item's details */
void mv_reveal(MapView *mv, const char *id); /* open the tree down to an item and select it */
void mv_reveal_function(MapView *mv, const char *addr);
void mv_opts_changed(MapView *mv);
void mv_start_summaries(MapView *mv, const LlmConfig *llm);
void mv_stop(MapView *mv);
void mv_export(MapView *mv);
void mv_pin(MapView *mv);                    /* copy the selected function's summary into the program's notes */
void mv_function_selected(MapView *mv, const char *addr);   /* NULL clears */
int mv_take_open_path(MapView *mv, char *out, size_t n);

/* Helpers (pure). */
const char *mv_scope_path(const MapView *mv, char *out, size_t n);   /* "" = nothing to scope to; "." = whole program */
void mv_scope_label(const MapView *mv, char *out, size_t n);
int mv_can_start(const MapView *mv);
cJSON *mv_plan_params(const MapView *mv);
void mv_base_url(const LlmConfig *llm, char *out, size_t n);
void mv_format_duration(double seconds, char *out, size_t n);
const char *mv_state_name(MvState s);

#endif
