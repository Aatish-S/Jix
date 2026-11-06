/* The "Agent activity" log: what an outside agent (Hermes, Claude Code, any MCP client) is doing through Jix, as the
 * bridge reports it (bridge/activity.py). Portable (no Win32) so it can be unit-tested; the window is activityui.h.
 *
 * The window polls "agent_activity_list" with a cursor {since, epoch}; al_apply() merges what comes back into a list of
 * calls (oldest first). A call is "running" from the moment the agent asks until Jix has answered. */
#ifndef JIX_ACTIVITY_H
#define JIX_ACTIVITY_H

#include <stddef.h>

#include "cJSON.h"
#include "textview.h"

#define AL_MAX_CALLS 300

typedef enum { AL_RUNNING = 0, AL_OK, AL_ERROR } AlState;
typedef enum { AK_READ = 0, AK_NOTES, AK_EDIT, AK_OPEN } AlKind;
typedef enum { AL_SHOW_ALL = 0, AL_SHOW_CHANGES, AL_SHOW_ERRORS, AL_FILTERS } AlFilter;

typedef struct {
    char call[72];    /* the id the MCP server gave this call */
    char tool[56];
    char client[56];  /* the agent's name, as it introduced itself */
    char args[312];   /* "function=main, max_lines=40" */
    AlState state;
    AlKind kind;
    double t;         /* when it started (seconds since 1970) */
    int ms;           /* how long Jix took, once finished */
    int size;         /* characters in the answer (the preview may be shorter) */
    long rev;         /* the bridge's change counter when this call last changed */
    char *preview;    /* the start of Jix's answer; owned */
} AlCall;

typedef struct {
    AlCall *calls;
    int n;
    char epoch[32];    /* which bridge session the cursor belongs to */
    long rev;          /* cursor: the newest change seen */
    int primed;        /* the first batch (history from before the window looked) has been merged */
    int unsupported;   /* the bridge does not know agent_activity_list (an older Jix bridge): stop asking */
    char sel[72];      /* the selected call's id, "" = none */
    int follow;        /* keep the newest call selected and in view */
    int filter;        /* AlFilter */
    int fresh, edits_done, notes_done;  /* since the last al_take() */
    char detail_call[72];
    long detail_rev;
    TextView detail;   /* the selected call, written out for reading */
    long list_stamp;   /* window bookkeeping: what the list was last scrolled for */
    char shown_call[72]; /* ... and which call the detail pane was last scrolled to the top for */
} AlLog;

void al_init(AlLog *a);
void al_free(AlLog *a);
/* Forget everything shown (the cursor starts over, so the next poll brings the bridge's whole log back unless it was cleared). */
void al_forget(AlLog *a);
/* The parameters of the next "agent_activity_list" request. Caller owns the result (bridge_request consumes it). */
cJSON *al_poll_params(const AlLog *a);
/* Merges an "agent_activity_list" result. Returns the number of calls that were added or changed, or -1 if `result` is no such answer. */
int al_apply(AlLog *a, const cJSON *result);
/* What happened since the last call: new calls, and finished edits / notes (so the lists in the window can be reloaded). Resets the counts. */
void al_take(AlLog *a, int *fresh, int *edits, int *notes);

const AlCall *al_find(const AlLog *a, const char *call);
int al_running(const AlLog *a);
int al_errors(const AlLog *a);
int al_changes(const AlLog *a);  /* finished edits and notes */
/* Whether the filter lets this call through. */
int al_visible(const AlLog *a, const AlCall *c);
int al_count_visible(const AlLog *a);
/* The newest call that passes the filter, or NULL. */
const AlCall *al_newest_visible(const AlLog *a);
const char *al_filter_label(int filter);
const char *al_kind_label(AlKind k);
/* "14:03:22  analyze_function  function=main    ok, 38 ms" - one line per call. */
void al_row_text(const AlCall *c, char *out, size_t n);
/* "hermes-agent: 12 calls, 1 running, 0 failed, 3 changes" */
void al_summary(const AlLog *a, char *out, size_t n);
/* Rebuilds `detail` for the selected call when it (or its answer) changed. Returns the text view, which may be empty. */
TextView *al_detail(AlLog *a);

#endif
