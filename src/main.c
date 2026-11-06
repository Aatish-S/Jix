/* Jix: three-pane Win32/GDI front end.
 *
 *   left   : function symbols fetched from the PyGhidra bridge
 *   centre : decompiled pseudocode (original / refactored / annotated)
 *   right  : local-LLM analysis stream, with buttons that inject results
 *            back into the centre pane
 *
 * Single-threaded. All sockets are non-blocking and are pumped once per frame
 * between Win32 message dispatch and Nuklear drawing, so the UI never waits on
 * Ghidra or the model.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NK_INCLUDE_FIXED_TYPES
#define NK_INCLUDE_STANDARD_IO
#define NK_INCLUDE_STANDARD_VARARGS
#define NK_INCLUDE_DEFAULT_ALLOCATOR
#define NK_IMPLEMENTATION
#define NK_GDI_IMPLEMENTATION
#include "nuklear.h"
#include "nuklear_gdi.h"

#include "theme.h"

#include "agent.h"
#include "analysis.h"
#include "annotate_ui.h"
#include "bookmarks.h"
#include "bridge_client.h"
#include "bridge_proc.h"
#include "find.h"
#include "highlight.h"
#include "llm.h"
#include "llm_proc.h"
#include "mcp.h"
#include "palette.h"
#include "probe.h"
#include "settings.h"
#include "textview.h"
#include "workspace.h"
#include "mapview.h"
#include "mapui.h"
#include "activity.h"
#include "activityui.h"

#define LIST_PAGE 2000
#define HISTORY_MAX 8
#define WS_POLL_MS 500u

typedef struct {
    char name[96];
    char addr[24];
    unsigned long long a; /* addr as a number */
    unsigned size;
} Func;

#define HIST_MAX 32
#define SUI_TAB_CONN 0
#define SUI_TAB_TOOLS 1
#define SUI_TAB_EDITOR 2

typedef enum { BAR_NONE, BAR_FIND, BAR_GOTO } BarMode;

/* the built-in model server (llama-server) that Jix starts */
enum { LP_OFF = 0, LP_CHECK, LP_STARTING, LP_READY, LP_FAILED, LP_MISSING };

/* The Settings window edits a draft copy; nothing changes until Apply / Save. */
typedef struct {
    int open;
    int tab;
    Settings d;
    char bridge_port[8], llm_port[8], ctx[8], temp[8], steps[8], maxtok[8];
    int show_key;
    int prev_provider;
    char err[240];
    char note[160]; /* "Saved." etc. */
    char ghidra_found[520], bridge_found[520], python_found[300]; /* what auto-detection resolves to */
    char gpu[8], par[8];                                           /* built-in model: GPU layers, parallel requests */
    char server_found[520], model_found[520];
    char detect_key[800];                                         /* the inputs those results belong to */
    int ghidra_ok, bridge_ok;
} SettingsUi;

typedef struct {
    char path[200]; /* relative to the workspace root, '/'-separated */
    unsigned long long size;
} WsFile;

typedef enum {
    ACT_NONE,
    ACT_OPEN_FOLDER,
    ACT_OPEN_FILE,
    ACT_REFRESH,
    ACT_CLOSE_PROGRAM,
    ACT_SAVE_CODE,
    ACT_SAVE_LOG,
    ACT_SETTINGS,
    ACT_FIND,
    ACT_GOTO,
    ACT_FIND_NEXT,
    ACT_FIND_PREV,
    ACT_BACK,
    ACT_FORWARD,
    ACT_ZOOM_IN,
    ACT_ZOOM_OUT,
    ACT_ZOOM_RESET,
    ACT_RUN_TOOL, /* tool index in App.action_arg */
    ACT_SHORTCUTS,
    ACT_RESTART_BRIDGE,
    ACT_BRIDGE_LOG,
    ACT_THINKING,
    ACT_NOTES,
    ACT_AGENTLOG,
    ACT_EXPORT_REPORT,
    ACT_SAVE_REPORT,
    ACT_UNDO_LAST,
    ACT_AI_TOOLS,
    ACT_SCAN_PE,
    ACT_SCAN_MEMORY,
    ACT_SCAN_RISKY,
    ACT_SCAN_CRYPTO,
    ACT_SCAN_IOCTL,
    ACT_SCAN_TABLES,
    ACT_SCAN_IMPORTS,
    ACT_SCAN_STRINGS,
    ACT_SCAN_CALLTREE,
    ACT_SCAN_REACH,
    ACT_SCAN_HEX,
    ACT_ANNOTATE,
    ACT_BOOKMARK,
    ACT_BOOKMARK_TAB,
    ACT_MAP_TAB,
    ACT_MAP_SUMMARIES,
    ACT_MAP_EXPORT,
    ACT_PALETTE,
    ACT_CALLGRAPH,
    ACT_LLM_RESTART,
    ACT_LLM_LOG,
    ACT_SETTINGS_APPLY_LLM,
    ACT_ESCAPE
} Action;
typedef enum { TAB_FILES, TAB_FUNCTIONS, TAB_BOOKMARKS, TAB_MAP } LeftTab;

/* Workspace: a folder of binaries on the bridge's machine, and the one program open in it. */
typedef struct {
    char root[WS_PATH_MAX];
    char state[16];     /* idle | loading | ready | error (as reported by the bridge) */
    char program[200];  /* open program, relative to root */
    char loading[200];
    char last_error[256];
    char loaded[200];   /* program the function list on screen belongs to */
    char pending_open[WS_PATH_MAX]; /* file to open once the folder is set (Open File...) */
    char start_folder[WS_PATH_MAX]; /* --workspace */
    char opening[WS_PATH_MAX];      /* folder of the workspace_open in flight */

    WsFile *files;
    int nfiles, files_cap, truncated;
    int *filtered, nfiltered;
    char filter[64], filter_applied[64];
    int files_version, filter_version;
    int show_all;

    RecentList recent;
    char recent_file[MAX_PATH];
    LeftTab tab;
    Action action;
    int action_arg;
    int polling, poll_inflight;
    uint64_t poll_at;
} Workspace;

typedef enum { VIEW_ORIGINAL, VIEW_REFACTORED, VIEW_ANNOTATED } ViewMode;

typedef struct {
    BridgeClient bridge;
    LlmClient *llm;
    FILE *trace;
    int trace_id;

    char program[96];
    Func *funcs;
    int nfuncs, funcs_cap, funcs_total;
    int *filtered, nfiltered;
    char filter[64], filter_applied[64];
    int funcs_version, filter_version;
    int selected;
    int list_gen; /* bumped per program so late list pages from the previous one are dropped */

    char cur_name[96], cur_addr[24];
    int decompiling;
    char *orig_code, *shown_code;
    ViewMode view;
    TextView code, chat;
    int code_scroll_reset;
    unsigned chat_seen_version;

    /* editor-style features of the code pane */
    struct {
        BarMode mode;
        char text[64];    /* find text */
        char gtext[64];   /* go-to text */
        char applied[64]; /* find text the current match/count were computed for */
        char msg[96];
        int cur_row;      /* display row of the current match, -1 none */
        int count;
        unsigned seen_version; /* code view version the count belongs to */
        int focus, scroll_to;
        int goto_row, scroll_to_row; /* highlighted row after "go to line"; -1 none */
        unsigned goto_version;
    } bar;
    char hist[HIST_MAX][24]; /* visited function addresses, oldest first */
    int hist_n, hist_pos, hist_nav;
    unsigned char *hl_blk;   /* per display row: starts inside a block comment */
    int *hl_line;            /* per display row: logical line number */
    int hl_cap, hl_rows, hl_cols;
    unsigned hl_version;

    Settings settings;
    char settings_file[MAX_PATH];
    SettingsUi sui;
    Probe probe_bridge, probe_model;
    int zoom_applied;

    /* Notes & edit history window (what is saved in the program, and Undo) */
    int nw_open, nw_tab, nw_stale;
    uint64_t nw_next_ms;
    cJSON *nw_notes, *nw_journal;
    char nw_filter[64], nw_filter_seen[64], nw_msg[200], nw_detail[700];
    char *report_text;
    int ctx_act, ctx_idx; /* a function-list context-menu choice, applied between frames */
    int cm_open, cm_fresh, cm_idx;
    float cm_x, cm_y;     /* where the right-click menu was opened */

    Agent *agent;        /* the tool-using AI */
    LlmClient *rllm;     /* the optional second, reasoning-only model the agent can consult */
    TextView think;      /* what the models reasoned (the "AI thinking" window) */
    int think_open, think_auto_opened, think_started, think_src;
    unsigned think_seen_version;
    unsigned think_turn;
    char ag_id[64], ag_summary[300];
    int ag_awaiting, ag_answer; /* an edit waits for approval; the answer button pressed (1 yes, 2 no, 3 allow all) */

    BridgeProc bp;       /* the Ghidra bridge we launched, if any */
    BridgeProc lp;       /* the built-in model server we launched, if any */
    Probe probe_builtin;
    int lp_state, lp_attempted, lp_reported;
    uint64_t lp_probe_at, lp_started_ms;
    char lp_msg[480];
    int bp_attempted, bp_reported;
    uint64_t start_ms;
    char exe_dir[MAX_PATH], data_dir[MAX_PATH]; /* data_dir: %APPDATA%\Jix */

    const McpTool *run_tool; /* NULL while idle or in free-form chat */
    int run_active;
    char run_addr[24], run_name[96];
    int reasoning;
    cJSON *history;      /* free-form chat turns (role/content objects) */
    char *assistant_acc; /* text of the assistant turn being streamed */
    size_t acc_len, acc_cap;

    RefactorResult refactor;
    int has_refactor;
    char refactor_addr[24];
    OverflowResult overflow;
    int has_overflow;
    char overflow_addr[24];

    /* Auto-annotate window: names and summarises unnamed functions in the background, callees first */
    int ann_open;
    AnnOptions ann_opt;
    char ann_max[12], ann_min[12];
    AnnStatus ann_st;
    cJSON *ann_recent;
    int ann_inflight, ann_started, ann_was_running;
    uint64_t ann_next_ms;
    char ann_msg[240];

    /* Agent activity window: what an outside agent (Hermes ...) is doing through Jix's MCP server, live */
    AlLog act;
    int act_open, act_inflight, act_auto_opened;
    uint64_t act_next_ms;

    /* command palette (Ctrl+K) and call-graph window */
    int pal_open, pal_focus, pal_sel, pal_move;
    char pal_q[64];
    int cg_open, cg_inflight;
    cJSON *cg_callers, *cg_callees;
    char cg_for[24];
    int fn_mode, fn_mode_applied; /* function list filter: 0 all, 1 named, 2 unnamed */

    cJSON *overview;     /* the dashboard shown while no function is selected */
    char ov_program[96];
    int ov_pending;

    /* Bookmarks of the open program (kept in %APPDATA%\Jix) */
    BookmarkList bm;
    char bm_file[MAX_PATH];
    int bm_sel;

    Workspace ws;
    MapView mv;          /* the code map: Map tab, summaries window, the line above the code */
    int mv_sum_open;

    char prompt[256];
    char model[96];
    char status[256];
} App;

static App g;
static HWND g_wnd;
static void think_toggle(void);
static void reasoner_sync(void);
static void notes_toggle(void);
static void nw_clear(void);
static void request_report(void);
static void undo_last_edit(void);
static void list_ai_tools(void);
static void run_scan(const char *title, const char *tool, const char *args_json);
static void ann_reset(void);
static void ann_toggle(void);
static void act_toggle(void);
static void bm_reload(void);
static void llm_proc_stop(void);
static int is_generated_name(const char *name);
static void pal_open_now(void);
static void overview_request(void);
static void llm_proc_reset(void);
static void bookmark_current(void);
static void scan_current(const char *title, const char *tool, const char *fmt);

/* ---- small helpers ------------------------------------------------------ */

static void set_status(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g.status, sizeof g.status, fmt, ap);
    va_end(ap);
}

static void chat_printf(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    tv_append(&g.chat, buf, strlen(buf));
}

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static void copy_to_clipboard(const char *utf8)
{
    int wn = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    HGLOBAL h;
    if (wn <= 0 || !OpenClipboard(g_wnd)) return;
    h = GlobalAlloc(GMEM_MOVEABLE, (SIZE_T)wn * sizeof(wchar_t));
    if (h) {
        wchar_t *w = (wchar_t *)GlobalLock(h);
        MultiByteToWideChar(CP_UTF8, 0, utf8, -1, w, wn);
        GlobalUnlock(h);
        EmptyClipboard();
        if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
    }
    CloseClipboard();
}

/* ---- function list ------------------------------------------------------ */

static int icontains(const char *hay, const char *needle)
{
    size_t n = strlen(needle), i;
    if (!n) return 1;
    for (i = 0; hay[i]; i++) {
        size_t j = 0;
        while (j < n && hay[i + j] && (hay[i + j] | 0x20) == (needle[j] | 0x20)) j++;
        if (j == n) return 1;
    }
    return 0;
}

/* FUN_..., sub_..., thunk_FUN_...: a name the decompiler made up, so the function is still unnamed */
static int is_generated_name(const char *name)
{
    return !strncmp(name, "FUN_", 4) || !strncmp(name, "SUB_", 4) || !strncmp(name, "sub_", 4) || !strncmp(name, "thunk_FUN_", 10) ||
           !strncmp(name, "LAB_", 4);
}

static void rebuild_filter(void)
{
    int i, n = 0;
    free(g.filtered);
    g.filtered = (int *)malloc((size_t)(g.nfuncs ? g.nfuncs : 1) * sizeof(int));
    if (!g.filtered) {
        g.nfiltered = 0;
        return;
    }
    for (i = 0; i < g.nfuncs; i++)
        if ((icontains(g.funcs[i].name, g.filter) || icontains(g.funcs[i].addr, g.filter)) &&
            (g.fn_mode == 0 || (g.fn_mode == 2) == is_generated_name(g.funcs[i].name)))
            g.filtered[n++] = i;
    g.nfiltered = n;
    g.fn_mode_applied = g.fn_mode;
    snprintf(g.filter_applied, sizeof g.filter_applied, "%s", g.filter);
    g.filter_version = g.funcs_version;
}

static void funcs_reset(void)
{
    g.nfuncs = 0;
    g.funcs_total = 0;
    g.selected = -1;
    g.funcs_version++;
}

static void funcs_add(const char *name, const char *addr, unsigned size)
{
    Func *f;
    if (g.nfuncs == g.funcs_cap) {
        int nc = g.funcs_cap ? g.funcs_cap * 2 : 1024;
        Func *p = (Func *)realloc(g.funcs, (size_t)nc * sizeof *p);
        if (!p) return;
        g.funcs = p;
        g.funcs_cap = nc;
    }
    f = &g.funcs[g.nfuncs++];
    snprintf(f->name, sizeof f->name, "%s", name);
    snprintf(f->addr, sizeof f->addr, "%s", addr);
    if (!parse_hex(addr, &f->a)) f->a = 0;
    f->size = size;
}

static void list_tag(char *buf, size_t n)
{
    snprintf(buf, n, "L%d", g.list_gen);
}

static void request_list_page(int offset)
{
    char tag[16];
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "offset", offset);
    cJSON_AddNumberToObject(p, "limit", LIST_PAGE);
    list_tag(tag, sizeof tag);
    bridge_request(&g.bridge, BR_REQ_LIST, "list_functions", p, tag);
}

/* ---- centre pane state -------------------------------------------------- */

static void show_code(const char *text, ViewMode mode)
{
    char *copy = dup_str(text);
    if (!copy) return;
    free(g.shown_code);
    g.shown_code = copy;
    g.view = mode;
    tv_set(&g.code, g.shown_code);
}

/* ---- navigation history ------------------------------------------------- */

static void hist_push(const char *addr)
{
    if (g.hist_pos >= 0 && g.hist_pos < g.hist_n && strcmp(g.hist[g.hist_pos], addr) == 0) return;
    g.hist_n = g.hist_pos + 1; /* a new jump drops the "forward" entries */
    if (g.hist_n == HIST_MAX) {
        memmove(g.hist[0], g.hist[1], (HIST_MAX - 1) * sizeof g.hist[0]);
        g.hist_n--;
    }
    snprintf(g.hist[g.hist_n++], sizeof g.hist[0], "%s", addr);
    g.hist_pos = g.hist_n - 1;
}

static int find_func_by_addr(const char *addr)
{
    int i;
    for (i = 0; i < g.nfuncs; i++)
        if (strcmp(g.funcs[i].addr, addr) == 0) return i;
    return -1;
}

static void select_function(int idx);

/* dir -1 = back, +1 = forward through previously viewed functions */
static void hist_go(int dir)
{
    int pos = g.hist_pos + dir, idx;
    if (pos < 0 || pos >= g.hist_n) return;
    idx = find_func_by_addr(g.hist[pos]);
    if (idx < 0) return;
    g.hist_pos = pos;
    g.hist_nav = 1;
    select_function(idx);
    g.hist_nav = 0;
}

static void select_function(int idx)
{
    Func *f = &g.funcs[idx];
    g.selected = idx;
    if (!g.hist_nav) hist_push(f->addr);
    snprintf(g.cur_name, sizeof g.cur_name, "%s", f->name);
    snprintf(g.cur_addr, sizeof g.cur_addr, "%s", f->addr);
    mv_function_selected(&g.mv, f->addr);
    free(g.orig_code);
    g.orig_code = NULL;
    show_code("Decompiling...", VIEW_ORIGINAL);
    g.code_scroll_reset = 1;
    g.decompiling = 1;
    /* free-form conversation belongs to one function */
    cJSON_Delete(g.history);
    g.history = cJSON_CreateArray();
    {
        cJSON *p = cJSON_CreateObject();
        cJSON_AddStringToObject(p, "address", f->addr);
        if (bridge_request(&g.bridge, BR_REQ_DECOMPILE, "decompile", p, f->addr) < 0) {
            g.decompiling = 0;
            show_code("Not connected to the Ghidra bridge.", VIEW_ORIGINAL);
        }
    }
}

/* Open a file (an exported map.html) with the program the system uses for it. */
static void open_external(const char *path)
{
    wchar_t wide[WS_PATH_MAX + 8];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, (int)(sizeof wide / sizeof wide[0])) <= 0) return;
    if ((INT_PTR)ShellExecuteW(g_wnd, L"open", wide, NULL, NULL, SW_SHOWNORMAL) <= 32) set_status("Could not open %s", path);
}

/* ---- workspace ---------------------------------------------------------- */

static int wide_to_utf8(const wchar_t *w, char *out, size_t n)
{
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)n, NULL, NULL) > 0;
}

static void ws_update_title(void)
{
    char base[WS_PATH_MAX], title[WS_PATH_MAX + 320];
    wchar_t wide[WS_PATH_MAX + 320];
    if (!g_wnd) return;
    if (g.ws.root[0]) {
        ws_basename(g.ws.root, base, sizeof base);
        if (g.ws.program[0]) snprintf(title, sizeof title, "%s - %s - Jix", g.ws.program, base);
        else snprintf(title, sizeof title, "%s - Jix", base);
    } else {
        snprintf(title, sizeof title, "Jix - offline binary analysis");
    }
    if (MultiByteToWideChar(CP_UTF8, 0, title, -1, wide, (int)(sizeof wide / sizeof wide[0])) > 0)
        SetWindowTextW(g_wnd, wide);
}

static void ws_files_reset(void)
{
    g.ws.nfiles = 0;
    g.ws.truncated = 0;
    g.ws.files_version++;
}

static void ws_files_add(const char *path, unsigned long long size)
{
    WsFile *f;
    if (g.ws.nfiles == g.ws.files_cap) {
        int nc = g.ws.files_cap ? g.ws.files_cap * 2 : 256;
        WsFile *p = (WsFile *)realloc(g.ws.files, (size_t)nc * sizeof *p);
        if (!p) return;
        g.ws.files = p;
        g.ws.files_cap = nc;
    }
    f = &g.ws.files[g.ws.nfiles++];
    snprintf(f->path, sizeof f->path, "%s", path);
    f->size = size;
}

static void ws_rebuild_filter(void)
{
    int i, n = 0;
    free(g.ws.filtered);
    g.ws.filtered = (int *)malloc((size_t)(g.ws.nfiles ? g.ws.nfiles : 1) * sizeof(int));
    if (!g.ws.filtered) {
        g.ws.nfiltered = 0;
        return;
    }
    for (i = 0; i < g.ws.nfiles; i++)
        if (icontains(g.ws.files[i].path, g.ws.filter)) g.ws.filtered[n++] = i;
    g.ws.nfiltered = n;
    snprintf(g.ws.filter_applied, sizeof g.ws.filter_applied, "%s", g.ws.filter);
    g.ws.filter_version = g.ws.files_version;
}

static void ws_request_list(void)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddBoolToObject(p, "all", g.ws.show_all);
    bridge_request(&g.bridge, BR_REQ_WS_LIST, "workspace_list", p, "");
}

static void ws_request_status(const char *tag)
{
    if (bridge_request(&g.bridge, BR_REQ_WS_STATUS, "workspace_status", NULL, tag) >= 0 && !strcmp(tag, "poll"))
        g.ws.poll_inflight = 1;
}

static void ws_open_folder(const char *path)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "path", path);
    snprintf(g.ws.opening, sizeof g.ws.opening, "%s", path);
    if (bridge_request(&g.bridge, BR_REQ_WS_OPEN, "workspace_open", p, "") < 0) {
        g.ws.pending_open[0] = '\0';
        set_status("Not connected to the Ghidra bridge.");
    }
}

static void ws_open_program(const char *rel)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "path", rel);
    if (bridge_request(&g.bridge, BR_REQ_WS_PROGRAM, "workspace_open_program", p, "open") < 0)
        set_status("Not connected to the Ghidra bridge.");
}

static void clear_program_view(void)
{
    if (g.agent) agent_reset(g.agent); /* what the AI learned belonged to the previous program */
    nw_clear();
    mv_reset(&g.mv);
    funcs_reset();
    g.list_gen++;
    g.program[0] = '\0';
    g.hist_n = 0;
    g.hist_pos = -1;
    g.bar.cur_row = -1;
    g.cur_name[0] = g.cur_addr[0] = '\0';
    g.decompiling = 0;
    bm_free(&g.bm);
    g.bm_sel = -1;
    cJSON_Delete(g.overview);
    g.overview = NULL;
    g.ov_pending = 0;
    ann_reset();
    free(g.orig_code);
    g.orig_code = NULL;
    show_code("Select a function from the list.", VIEW_ORIGINAL);
}

static void load_program_functions(void)
{
    clear_program_view();
    bridge_request(&g.bridge, BR_REQ_INFO, "program_info", NULL, "");
    request_list_page(0);
}

static void json_str(const cJSON *o, const char *key, char *dst, size_t n)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    snprintf(dst, n, "%s", cJSON_IsString(v) && v->valuestring ? v->valuestring : "");
}

/* Adopt a workspace_status result (root / state / program / loading / error). */
static void ws_apply_status(const cJSON *st)
{
    char root[WS_PATH_MAX], err[sizeof g.ws.last_error];
    int root_changed;
    json_str(st, "root", root, sizeof root);
    json_str(st, "state", g.ws.state, sizeof g.ws.state);
    json_str(st, "program", g.ws.program, sizeof g.ws.program);
    json_str(st, "loading", g.ws.loading, sizeof g.ws.loading);
    json_str(st, "error", err, sizeof err);

    root_changed = strcmp(root, g.ws.root) != 0;
    snprintf(g.ws.root, sizeof g.ws.root, "%s", root);
    if (root_changed) {
        ws_files_reset();
        if (root[0]) {
            ws_request_list();
            recent_add(&g.ws.recent, root);
            recent_save(&g.ws.recent, g.ws.recent_file);
            g.ws.tab = TAB_FILES;
        }
    }

    if (g.ws.program[0] && strcmp(g.ws.program, g.ws.loaded) != 0) {
        snprintf(g.ws.loaded, sizeof g.ws.loaded, "%s", g.ws.program);
        snprintf(g.settings.last_root, sizeof g.settings.last_root, "%s", g.ws.root);
        snprintf(g.settings.last_program, sizeof g.settings.last_program, "%s", g.ws.program);
        settings_save(&g.settings, g.settings_file);
        load_program_functions();
        g.ws.tab = TAB_FUNCTIONS;
    } else if (!g.ws.program[0] && g.ws.loaded[0]) {
        g.ws.loaded[0] = '\0';
        clear_program_view();
    }

    g.ws.polling = strcmp(g.ws.state, "loading") == 0;
    if (g.ws.polling) {
        g.ws.poll_at = nb_now_ms() + WS_POLL_MS;
        set_status("Opening %s - analysis can take minutes for large binaries...", g.ws.loading);
    }
    if (err[0] && strcmp(err, g.ws.last_error) != 0) set_status("Open failed: %s", err);
    snprintf(g.ws.last_error, sizeof g.ws.last_error, "%s", err);
    ws_update_title();
}

static void ws_tick(void)
{
    if (g.ws.polling && !g.ws.poll_inflight && nb_now_ms() >= g.ws.poll_at) ws_request_status("poll");
}

/* -- native dialogs -- */

static int CALLBACK browse_cb(HWND h, UINT msg, LPARAM lp, LPARAM data)
{
    (void)lp;
    if (msg == BFFM_INITIALIZED && data) SendMessageW(h, BFFM_SETSELECTIONW, TRUE, data);
    return 0;
}

static int pick_folder(char *out, size_t n)
{
    BROWSEINFOW bi;
    wchar_t disp[MAX_PATH], init[WS_PATH_MAX], path[MAX_PATH];
    LPITEMIDLIST pidl;
    int ok = 0;
    memset(&bi, 0, sizeof bi);
    bi.hwndOwner = g_wnd;
    bi.pszDisplayName = disp;
    bi.lpszTitle = L"Open a folder of binaries";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    if (g.ws.root[0] && MultiByteToWideChar(CP_UTF8, 0, g.ws.root, -1, init, WS_PATH_MAX) > 0) {
        bi.lpfn = browse_cb;
        bi.lParam = (LPARAM)init;
    }
    pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return 0;
    if (SHGetPathFromIDListW(pidl, path)) ok = wide_to_utf8(path, out, n);
    CoTaskMemFree(pidl);
    return ok;
}

static int pick_file(char *out, size_t n)
{
    OPENFILENAMEW ofn;
    wchar_t file[MAX_PATH] = L"";
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_wnd;
    ofn.lpstrFilter = L"Binaries\0*.dll;*.exe;*.sys;*.drv;*.ocx;*.cpl;*.so;*.dylib;*.elf;*.bin\0All files\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = L"Open a binary";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    return GetOpenFileNameW(&ofn) && wide_to_utf8(file, out, n);
}

/* Menu items and shortcuts only record an action; it runs between frames, because a modal
 * dialog must not open in the middle of building a Nuklear frame. */
static void run_extra_action(Action a, int *dialog); /* editor / settings actions, defined below */

static void run_action(struct nk_context *ctx)
{
    Action a = g.ws.action;
    char path[WS_PATH_MAX];
    int dialog = 0;
    g.ws.action = ACT_NONE;
    switch (a) {
    case ACT_OPEN_FOLDER:
        dialog = 1;
        if (pick_folder(path, sizeof path)) ws_open_folder(path);
        break;
    case ACT_OPEN_FILE:
        dialog = 1;
        if (pick_file(path, sizeof path)) {
            char *slash = strrchr(path, '\\');
            if (!slash) slash = strrchr(path, '/');
            if (slash) {
                snprintf(g.ws.pending_open, sizeof g.ws.pending_open, "%s", slash + 1);
                if (slash == path + 2 && path[1] == ':') slash++; /* keep the root slash: "C:\" */
                *slash = '\0';
                ws_open_folder(path);
            }
        }
        break;
    case ACT_REFRESH:
        if (g.ws.root[0]) ws_request_list();
        break;
    case ACT_CLOSE_PROGRAM:
        g.settings.last_program[0] = '\0'; /* closed on purpose: do not reopen it next time */
        settings_save(&g.settings, g.settings_file);
        bridge_request(&g.bridge, BR_REQ_WS_PROGRAM, "workspace_close_program", NULL, "close");
        break;
    case ACT_NONE:
        break;
    default:
        run_extra_action(a, &dialog);
        break;
    }
    if (dialog) { /* the dialog swallowed the button-up: release it for Nuklear */
        POINT pt;
        GetCursorPos(&pt);
        ScreenToClient(g_wnd, &pt);
        nk_input_begin(ctx);
        nk_input_button(ctx, NK_BUTTON_LEFT, pt.x, pt.y, 0);
        nk_input_end(ctx);
    }
}

/* ---- editor features, settings, external tools --------------------------- */

static void bridge_restart(void);
static void show_bridge_log(void);
static void sui_detect(SettingsUi *u);

static struct nk_context *g_ctx;
static GdiFont *g_font;
static int g_dpi = 96;

static void apply_zoom(int pct)
{
    GdiFont *nf;
    if (pct < ZOOM_MIN) pct = ZOOM_MIN;
    if (pct > ZOOM_MAX) pct = ZOOM_MAX;
    if (pct == g.zoom_applied) return;
    nf = nk_gdifont_create("Consolas", 15 * g_dpi * pct / (96 * 100));
    if (!nf) return;
    nk_gdi_set_font(nf);
    nk_gdifont_del(g_font);
    g_font = nf;
    g.zoom_applied = pct;
    g.settings.zoom_pct = pct;
}

static int write_text_file(const char *utf8_path, const char *text)
{
    wchar_t wide[WS_PATH_MAX + 8];
    FILE *f;
    size_t n = strlen(text);
    int ok;
    if (MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wide, (int)(sizeof wide / sizeof wide[0])) <= 0) return -1;
    f = _wfopen(wide, L"wb");
    if (!f) return -1;
    ok = fwrite(text, 1, n, f) == n;
    ok &= fclose(f) == 0;
    return ok ? 0 : -1;
}

static int pick_save_file(const char *default_name, char *out, size_t n)
{
    OPENFILENAMEW ofn;
    wchar_t file[MAX_PATH] = L"";
    MultiByteToWideChar(CP_UTF8, 0, default_name, -1, file, MAX_PATH);
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_wnd;
    ofn.lpstrFilter = L"C source\0*.c\0Text\0*.txt\0All files\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"c";
    ofn.lpstrTitle = L"Save as";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    return GetSaveFileNameW(&ofn) && wide_to_utf8(file, out, n);
}

static void save_text(const char *what, const char *default_name, const char *text)
{
    char path[WS_PATH_MAX];
    if (!text || !*text) {
        set_status("Nothing to save.");
        return;
    }
    if (!pick_save_file(default_name, path, sizeof path)) return;
    if (write_text_file(path, text) == 0) set_status("Saved %s to %s", what, path);
    else set_status("Could not write %s", path);
}

/* -- find / go to -- */

static void bar_open(BarMode m)
{
    g.bar.mode = m;
    g.bar.focus = 1;
    g.bar.msg[0] = '\0';
}

static void find_step(int forward)
{
    if (!g.bar.text[0]) return;
    g.bar.cur_row = find_next_row(&g.code, g.bar.text, g.bar.cur_row, forward);
    g.bar.scroll_to = g.bar.cur_row >= 0;
}

static void do_goto(void)
{
    unsigned long long v = 0;
    GotoKind k = parse_goto(g.bar.gtext, &v);
    int i, found = -1;
    g.bar.msg[0] = '\0';
    if (k == GOTO_NONE) {
        snprintf(g.bar.msg, sizeof g.bar.msg, "Enter a line number, a 0x address or a function name.");
    } else if (k == GOTO_LINE) {
        int r;
        for (r = 0; r < g.hl_rows; r++)
            if (g.hl_line[r] == (int)v) break;
        if (r >= g.hl_rows || !g.shown_code) {
            snprintf(g.bar.msg, sizeof g.bar.msg, "No line %llu.", v);
        } else {
            g.bar.goto_row = r;
            g.bar.goto_version = g.code.version;
            g.bar.scroll_to_row = r;
            g.bar.mode = BAR_NONE;
        }
    } else {
        if (k == GOTO_ADDRESS) {
            for (i = 0; i < g.nfuncs; i++)
                if (g.funcs[i].a == v || (g.funcs[i].size && v > g.funcs[i].a && v < g.funcs[i].a + g.funcs[i].size)) {
                    found = i;
                    break;
                }
            if (found < 0) snprintf(g.bar.msg, sizeof g.bar.msg, "No function contains 0x%llx.", v);
        } else {
            for (i = 0; i < g.nfuncs && found < 0; i++)
                if (_stricmp(g.funcs[i].name, g.bar.gtext) == 0) found = i;
            for (i = 0; i < g.nfuncs && found < 0; i++)
                if (icontains(g.funcs[i].name, g.bar.gtext)) found = i;
            if (found < 0) snprintf(g.bar.msg, sizeof g.bar.msg, "No function named like '%s'.", g.bar.gtext);
        }
        if (found >= 0) {
            select_function(found);
            g.ws.tab = TAB_FUNCTIONS;
            g.bar.mode = BAR_NONE;
        }
    }
}

/* -- external tools -- */

static int launch_command(const char *cmd_utf8)
{
    wchar_t wide[2048];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    if (MultiByteToWideChar(CP_UTF8, 0, cmd_utf8, -1, wide, (int)(sizeof wide / sizeof wide[0])) <= 0) return -1;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, wide, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

static void run_tool(int i)
{
    const ExtTool *t;
    char file[WS_PATH_MAX * 2] = "", code[MAX_PATH * 2] = "", cmd[1024];
    char *c;
    if (i < 0 || i >= SETTINGS_TOOLS_MAX || !g.settings.tools[i].cmd[0]) return;
    t = &g.settings.tools[i];
    if (strstr(t->cmd, "{file}")) {
        if (!g.ws.root[0] || !g.ws.program[0]) {
            set_status("%s needs an open program ({file}); open one first.", t->name);
            return;
        }
        snprintf(file, sizeof file, "%s\\%s", g.ws.root, g.ws.program);
        for (c = file; *c; c++)
            if (*c == '/') *c = '\\';
    }
    if (strstr(t->cmd, "{code}")) {
        char tmp[MAX_PATH];
        if (!g.shown_code || !g.orig_code) {
            set_status("%s needs decompiled code ({code}); select a function first.", t->name);
            return;
        }
        GetTempPathA(sizeof tmp, tmp);
        snprintf(code, sizeof code, "%sjix_code.c", tmp);
        if (write_text_file(code, g.shown_code) < 0) {
            set_status("Could not write the temporary code file %s", code);
            return;
        }
    }
    if (expand_tool_command(t->cmd, file, code, g.cur_name, g.cur_addr, cmd, sizeof cmd) < 0) {
        set_status("%s: command too long, or a value contains a quote character.", t->name);
        return;
    }
    if (launch_command(cmd) < 0) set_status("Could not start %s: %s", t->name, cmd);
    else set_status("Started %s.", t->name[0] ? t->name : cmd);
}

/* -- settings -- */

static void sui_fill_buffers(SettingsUi *u)
{
    snprintf(u->bridge_port, sizeof u->bridge_port, "%d", u->d.bridge_port);
    snprintf(u->llm_port, sizeof u->llm_port, "%d", u->d.llm.port);
    snprintf(u->ctx, sizeof u->ctx, "%d", u->d.llm.num_ctx);
    snprintf(u->maxtok, sizeof u->maxtok, "%d", u->d.llm.max_tokens);
    snprintf(u->temp, sizeof u->temp, "%.2f", u->d.llm.temperature);
    snprintf(u->steps, sizeof u->steps, "%d", u->d.agent_max_steps);
    snprintf(u->gpu, sizeof u->gpu, "%d", u->d.llama_gpu_layers);
    snprintf(u->par, sizeof u->par, "%d", u->d.llama_parallel);
}

static void sui_open(void)
{
    SettingsUi *u = &g.sui;
    u->d = g.settings;
    sui_fill_buffers(u);
    sui_detect(u);
    u->show_key = 0;
    u->err[0] = u->note[0] = '\0';
    u->open = 1;
    if (g_ctx) {
        nk_window_show(g_ctx, "settings", NK_SHOWN);
        nk_window_set_focus(g_ctx, "settings");
    }
}

static int sui_collect(SettingsUi *u, char *err, size_t n)
{
    double temp = atof(u->temp);
    u->d.bridge_port = atoi(u->bridge_port);
    u->d.llm.port = atoi(u->llm_port);
    u->d.llm.num_ctx = atoi(u->ctx);
    u->d.llm.max_tokens = atoi(u->maxtok);
    if (temp < 0.0 || temp > 2.0) {
        snprintf(err, n, "Temperature must be between 0 and 2.");
        return -1;
    }
    u->d.llm.temperature = temp;
    u->d.llama_gpu_layers = atoi(u->gpu);
    u->d.llama_parallel = atoi(u->par);
    if (u->d.llama_gpu_layers < 0 || u->d.llama_gpu_layers > 999 || u->d.llama_parallel < 1 || u->d.llama_parallel > 16) {
        snprintf(err, n, "GPU layers must be 0-999 and parallel requests 1-16.");
        return -1;
    }
    u->d.agent_max_steps = atoi(u->steps);
    if (u->d.agent_max_steps < 1 || u->d.agent_max_steps > 50) {
        snprintf(err, n, "Agent max steps must be between 1 and 50.");
        return -1;
    }
    return settings_validate(&u->d, err, n);
}

static int llm_connection_changed(const LlmConfig *a, const LlmConfig *b)
{
    return a->provider != b->provider || a->port != b->port || strcmp(a->host, b->host) != 0 ||
           strcmp(a->path, b->path) != 0 || strcmp(a->api_key, b->api_key) != 0;
}

static void reset_workspace_state(void)
{
    g.ws.root[0] = g.ws.state[0] = g.ws.program[0] = g.ws.loading[0] = g.ws.loaded[0] = '\0';
    g.ws.last_error[0] = g.ws.pending_open[0] = '\0';
    g.ws.polling = g.ws.poll_inflight = 0;
    ws_files_reset();
    clear_program_view();
    ws_update_title();
}

static void apply_runtime_settings(const Settings *old)
{
    const Settings *s = &g.settings;
    int conn_changed = old->bridge_port != s->bridge_port || strcmp(old->bridge_host, s->bridge_host) != 0;
    int launch_changed = old->bridge_autostart != s->bridge_autostart || strcmp(old->ghidra_dir, s->ghidra_dir) != 0 ||
                         strcmp(old->python_cmd, s->python_cmd) != 0 || strcmp(old->bridge_dir, s->bridge_dir) != 0;
    if (conn_changed) {
        bridge_shutdown(&g.bridge);
        bridge_init(&g.bridge, s->bridge_host, s->bridge_port);
        probe_cancel(&g.probe_bridge);
        reset_workspace_state();
        set_status("Connecting to the Ghidra bridge at %s:%d ...", s->bridge_host, s->bridge_port);
    } else {
        set_status("Settings applied.");
    }
    if (conn_changed || launch_changed) { /* a bridge we started must be relaunched with the new settings */
        bp_stop(&g.bp);
        g.bp.state = BP_IDLE;
        g.bp_attempted = 0;
        g.start_ms = nb_now_ms() - 1500u; /* start straight away if nothing is listening */
    }
    if (old->llm.provider != s->llm.provider || old->llm.port != s->llm.port || old->llm.num_ctx != s->llm.num_ctx ||
        strcmp(old->llm.model, s->llm.model) != 0 || strcmp(old->llama_server, s->llama_server) != 0 ||
        strcmp(old->model_path, s->model_path) != 0 || old->llama_gpu_layers != s->llama_gpu_layers ||
        old->llama_parallel != s->llama_parallel || strcmp(old->llama_extra, s->llama_extra) != 0 ||
        old->builtin_autostart != s->builtin_autostart)
        llm_proc_reset(); /* the built-in model server must be relaunched with the new settings */
    *llm_config(g.llm) = s->llm;
    if (g.agent) {
        agent_set_options(g.agent, s->agent_auto_approve, s->agent_max_steps);
        agent_set_auto_safe(g.agent, s->agent_auto_safe);
        agent_set_compaction(g.agent, s->agent_compact);
    }
    reasoner_sync();
    snprintf(g.model, sizeof g.model, "%s", s->llm.model);
    if (llm_connection_changed(&old->llm, &s->llm) || strcmp(old->llm.model, s->llm.model) != 0)
        chat_printf("(model server: %s at %s:%d, model %s)\n\n", llm_provider_name(s->llm.provider), s->llm.host,
                    s->llm.port, s->llm.model);
    apply_zoom(s->zoom_pct);
    g.hl_version = 0; /* display options may have changed */
}

static void sui_apply(int close)
{
    SettingsUi *u = &g.sui;
    Settings old = g.settings;
    char err[sizeof u->err];
    u->err[0] = u->note[0] = '\0';
    if (sui_collect(u, err, sizeof err) < 0) {
        snprintf(u->err, sizeof u->err, "%s", err);
        return;
    }
    if (llm_busy(g.llm) && llm_connection_changed(&old.llm, &u->d.llm)) {
        snprintf(u->err, sizeof u->err, "An analysis is running: cancel it before changing the model server.");
        return;
    }
    g.settings = u->d;
    apply_runtime_settings(&old);
    if (settings_save(&g.settings, g.settings_file) < 0)
        snprintf(u->err, sizeof u->err, "Applied, but could not write %s", g.settings_file);
    else
        snprintf(u->note, sizeof u->note, "Saved.");
    if (close) u->open = 0;
}

static void default_save_name(char *out, size_t n)
{
    size_t i;
    snprintf(out, n, "%s.c", g.cur_name[0] ? g.cur_name : "code");
    for (i = 0; out[i]; i++)
        if (!(out[i] == '.' || out[i] == '-' || out[i] == '_' || (out[i] >= '0' && out[i] <= '9') ||
              (out[i] >= 'a' && out[i] <= 'z') || (out[i] >= 'A' && out[i] <= 'Z')))
            out[i] = '_';
}

static void run_extra_action(Action a, int *dialog)
{
    char name[128];
    switch (a) {
    case ACT_SAVE_CODE:
        *dialog = 1;
        default_save_name(name, sizeof name);
        save_text("code", name, g.shown_code);
        break;
    case ACT_SAVE_LOG:
        *dialog = 1;
        save_text("analysis log", "jix-analysis.txt", g.chat.text);
        break;
    case ACT_SETTINGS: sui_open(); break;
    case ACT_RESTART_BRIDGE: bridge_restart(); break;
    case ACT_BRIDGE_LOG: show_bridge_log(); break;
    case ACT_THINKING: think_toggle(); break;
    case ACT_NOTES: notes_toggle(); break;
    case ACT_AGENTLOG: act_toggle(); break;
    case ACT_EXPORT_REPORT: request_report(); break;
    case ACT_UNDO_LAST: undo_last_edit(); break;
    case ACT_AI_TOOLS: list_ai_tools(); break;
    case ACT_SCAN_PE: run_scan("PE facts", "get_pe_info", "{}"); break;
    case ACT_SCAN_MEMORY: run_scan("Memory map", "get_memory_map", "{}"); break;
    case ACT_SCAN_RISKY: run_scan("Risky calls", "scan_dangerous_calls", "{\"limit\":25}"); break;
    case ACT_SCAN_CRYPTO:
        run_scan("Crypto constants", "find_constants", "{\"preset\":\"crypto\",\"limit\":25}");
        run_scan("Crypto tables", "find_bytes", "{\"preset\":\"crypto\"}");
        break;
    case ACT_SCAN_IOCTL: run_scan("I/O control codes", "find_ioctls", "{\"limit\":40}"); break;
    case ACT_SCAN_TABLES: run_scan("Function-pointer tables", "find_function_tables", "{}"); break;
    case ACT_SCAN_IMPORTS: run_scan("Imports", "list_imports", "{\"limit\":100}"); break;
    case ACT_SCAN_STRINGS: run_scan("Strings", "search_strings", "{\"limit\":100}"); break;
    case ACT_SCAN_CALLTREE: scan_current("Call tree", "get_call_tree", "{\"function\":\"%s\",\"direction\":\"callees\",\"depth\":3}"); break;
    case ACT_SCAN_REACH: scan_current("Library functions reachable", "reachable_imports", "{\"function\":\"%s\"}"); break;
    case ACT_SCAN_HEX: scan_current("Hex dump", "read_bytes", "{\"address\":\"%s\",\"length\":256}"); break;
    case ACT_ANNOTATE: ann_toggle(); break;
    case ACT_BOOKMARK: bookmark_current(); break;
    case ACT_BOOKMARK_TAB: g.ws.tab = TAB_BOOKMARKS; break;
    case ACT_MAP_TAB: g.ws.tab = TAB_MAP; break;
    case ACT_MAP_SUMMARIES:
        g.ws.tab = TAB_MAP;
        g.mv_sum_open = 1;
        break;
    case ACT_MAP_EXPORT:
        g.ws.tab = TAB_MAP;
        mv_export(&g.mv);
        break;
    case ACT_PALETTE:
        if (g.pal_open) g.pal_open = 0;
        else pal_open_now();
        break;
    case ACT_CALLGRAPH:
        g.cg_open = !g.cg_open;
        if (g.cg_open) {
            g.cg_for[0] = '\0';
            g.cg_inflight = 0;
        }
        break;
    case ACT_LLM_RESTART:
        if (g.settings.llm.provider == LLM_PROVIDER_BUILTIN) {
            llm_proc_reset();
            set_status("Restarting the built-in model server...");
        } else {
            set_status("The model server is not managed by Jix (Settings > Connections > Provider: Built-in model).");
        }
        break;
    case ACT_SETTINGS_APPLY_LLM:
        sui_apply(0);
        llm_proc_reset();
        break;
    case ACT_LLM_LOG: {
        char cmd[MAX_PATH * 2];
        snprintf(cmd, sizeof cmd, "notepad.exe \"%s\\llm.log\"", g.data_dir);
        if (launch_command(cmd) < 0) set_status("Could not open %s\\llm.log", g.data_dir);
        break;
    }
    case ACT_SAVE_REPORT:
        *dialog = 1;
        if (g.report_text) save_text("report", "jix-report.md", g.report_text);
        break;
    case ACT_FIND: bar_open(BAR_FIND); break;
    case ACT_GOTO: bar_open(BAR_GOTO); break;
    case ACT_FIND_NEXT:
    case ACT_FIND_PREV:
        if (!g.bar.text[0]) {
            bar_open(BAR_FIND);
        } else {
            g.bar.mode = BAR_FIND; /* show the highlights again if the bar was closed */
            find_step(a == ACT_FIND_NEXT);
        }
        break;
    case ACT_BACK: hist_go(-1); break;
    case ACT_FORWARD: hist_go(1); break;
    case ACT_ZOOM_IN:
    case ACT_ZOOM_OUT:
    case ACT_ZOOM_RESET:
        apply_zoom(a == ACT_ZOOM_RESET ? 100 : g.zoom_applied + (a == ACT_ZOOM_IN ? 10 : -10));
        settings_save(&g.settings, g.settings_file);
        break;
    case ACT_RUN_TOOL: run_tool(g.ws.action_arg); break;
    case ACT_SHORTCUTS:
        *dialog = 1;
        MessageBoxA(g_wnd,
                    "Ctrl+O   Open folder\n"
                    "Ctrl+S   Save the shown code\n"
                    "F5       Refresh the file list\n"
                    "Ctrl+F   Find in code      F3 / Shift+F3  next / previous\n"
                    "Ctrl+G   Go to line, 0x address or function name\n"
                    "Alt+Left / Alt+Right   Back / forward through viewed functions\n"
                    "Ctrl+K   Command palette: any action or function by typing\n"
                    "Ctrl+D   Bookmark / un-bookmark the shown function\n"
                    "Ctrl+= / Ctrl+- / Ctrl+0   Zoom in / out / reset (Ctrl+wheel too)\n"
                    "Ctrl+,   Settings\n"
                    "Esc      Close the find bar or Settings",
                    "Jix - keyboard shortcuts", MB_OK | MB_ICONINFORMATION);
        break;
    case ACT_ESCAPE:
        if (g.pal_open) g.pal_open = 0;
        else if (g.cm_open) g.cm_open = 0;
        else if (g.sui.open) g.sui.open = 0;
        else g.bar.mode = BAR_NONE;
        break;
    default: break;
    }
}

/* ---- Ghidra bridge supervision -------------------------------------------- */

static void bridge_start_failed(const char *msg)
{
    chat_printf("! %s\n\n", msg);
    set_status("%s", msg);
}

/* Launches `python -m bridge` for the configured host/port, hidden, logging to bridge.log. */
static void bridge_autostart_try(void)
{
    char ghidra[520], root[520], python[300], cmd[1400], proj[MAX_PATH + 32], log[MAX_PATH + 32], err[300];
    const Settings *st = &g.settings;
    g.bp_reported = 0;
    if (!nb_host_is_loopback(st->bridge_host)) {
        bridge_start_failed("The bridge host is not local, so Jix will not start a bridge for it.");
        return;
    }
    if (!bp_find_ghidra(st->ghidra_dir, ghidra, sizeof ghidra)) {
        bridge_start_failed("Ghidra was not found, so the bridge was not started. Set the Ghidra folder in File > Settings "
                            "(the folder that contains ghidraRun.bat), or start the bridge by hand.");
        return;
    }
    if (!bp_find_bridge_root(g.exe_dir, st->bridge_dir, root, sizeof root)) {
        bridge_start_failed("Could not find the bridge folder (bridge\\__main__.py) near jix.exe. Set it in File > Settings.");
        return;
    }
    bp_find_python(st->python_cmd, root, python, sizeof python);
    snprintf(proj, sizeof proj, "%s\\ghidra_projects", g.data_dir);
    CreateDirectoryA(proj, NULL);
    snprintf(log, sizeof log, "%s\\bridge.log", g.data_dir);
    if (bp_build_command(python, st->bridge_host, st->bridge_port, proj, cmd, sizeof cmd) < 0) {
        bridge_start_failed("The bridge command line is too long; use shorter paths in Settings.");
        return;
    }
    if (st->java_home[0]) { /* the JDK that setup downloaded: Ghidra and PyGhidra find Java through JAVA_HOME and PATH */
        static char path[32768];
        DWORD got = GetEnvironmentVariableA("PATH", path + 0, 16000);
        char joined[32768];
        SetEnvironmentVariableA("JAVA_HOME", st->java_home);
        snprintf(joined, sizeof joined, "%s\\bin;%s", st->java_home, got ? path : "");
        SetEnvironmentVariableA("PATH", joined);
    }
    if (bp_start(&g.bp, cmd, root, log, "GHIDRA_INSTALL_DIR", ghidra, err, sizeof err) < 0) {
        char msg[400];
        snprintf(msg, sizeof msg, "Could not start the Ghidra bridge (%s): %s", python, err);
        bridge_start_failed(msg);
        return;
    }
    chat_printf("(starting the Ghidra bridge: Ghidra at %s, Python %s)\n\n", ghidra, python);
    set_status("Starting the Ghidra bridge (Ghidra needs a few seconds)...");
}

static void bridge_restart(void)
{
    bp_stop(&g.bp);
    g.bp.state = BP_IDLE;
    g.bp_attempted = 1;
    bridge_autostart_try();
}

static void show_bridge_log(void)
{
    char cmd[MAX_PATH * 2];
    snprintf(cmd, sizeof cmd, "notepad.exe \"%s\\bridge.log\"", g.data_dir);
    if (launch_command(cmd) < 0) set_status("Could not open %s\\bridge.log", g.data_dir);
}

/* Called every frame: reports a bridge that died, and starts one when nothing is listening. */
static int bridge_supervise(void)
{
    uint64_t now = nb_now_ms();
    int changed = 0;
    if (g.bp.state == BP_RUNNING) bp_poll(&g.bp);
    if (g.bp.state == BP_EXITED && !g.bp_reported) {
        g.bp_reported = 1;
        changed = 1;
        chat_printf("! %s\n(log: %s\\bridge.log, File > Show Bridge Log; File > Restart Ghidra Bridge to try again)\n\n",
                    g.bp.err, g.data_dir);
        set_status("%s", g.bp.err);
    }
    if (!g.settings.bridge_autostart || g.bp_attempted || bridge_is_connected(&g.bridge)) return changed;
    if (now - g.start_ms < 1500u) return changed; /* give an already-running bridge a chance to answer first */
    g.bp_attempted = 1;
    bridge_autostart_try();
    return 1;
}

/* ---- the built-in model server (llama.cpp's llama-server), started with the app and stopped with it ---- */

static const char *lp_state_word(void)
{
    switch (g.lp_state) {
    case LP_CHECK:
    case LP_STARTING: return "starting";
    case LP_READY: return "ready";
    case LP_FAILED: return "failed";
    case LP_MISSING: return "not installed";
    default: return "";
    }
}

static void lp_resolve(char *server, size_t sn, char *model, size_t mn)
{
    char runtime[520];
    if (!lp_find_runtime(g.exe_dir, g.data_dir, runtime, sizeof runtime)) runtime[0] = '\0';
    if (!lp_find_server(g.settings.llama_server, runtime, server, sn)) server[0] = '\0';
    if (!lp_find_model(g.settings.model_path, runtime, model, mn)) model[0] = '\0';
}

static void llm_proc_start(void)
{
    char server[520], model[520], cmd[2300], log[MAX_PATH + 32], err[300], wd[520], *slash;
    const Settings *st = &g.settings;
    g.lp_reported = 0;
    g.lp_msg[0] = '\0';
    lp_resolve(server, sizeof server, model, sizeof model);
    if (!server[0] || !model[0]) {
        g.lp_state = LP_MISSING;
        snprintf(g.lp_msg, sizeof g.lp_msg, "The built-in model is not installed (%s not found). Run Setup Jix.bat, or set the paths in File > Settings > Built-in model.",
                 !server[0] ? "llama-server" : "the model file");
        chat_printf("! %s\n\n", g.lp_msg);
        set_status("%s", g.lp_msg);
        return;
    }
    if (lp_build_command(server, model, st->llm.port, st->llama_gpu_layers, st->llm.num_ctx, st->llama_parallel, st->llm.model, st->llama_extra, cmd, sizeof cmd) < 0) {
        g.lp_state = LP_FAILED;
        snprintf(g.lp_msg, sizeof g.lp_msg, "The model server command line is too long; use shorter paths in Settings.");
        set_status("%s", g.lp_msg);
        return;
    }
    snprintf(wd, sizeof wd, "%s", server);
    slash = strrchr(wd, '\\');
    if (slash) *slash = '\0';
    else wd[0] = '\0';
    snprintf(log, sizeof log, "%s\\llm.log", g.data_dir);
    if (bp_start(&g.lp, cmd, wd, log, NULL, NULL, err, sizeof err) < 0) {
        g.lp_state = LP_FAILED;
        snprintf(g.lp_msg, sizeof g.lp_msg, "Could not start the model server (%s): %s", server, err);
        chat_printf("! %s\n\n", g.lp_msg);
        set_status("%s", g.lp_msg);
        return;
    }
    g.lp.what = "The built-in model server";
    g.lp.diagnose = lp_diagnose;
    g.lp_state = LP_STARTING;
    g.lp_started_ms = nb_now_ms();
    g.lp_probe_at = g.lp_started_ms + 1500u;
    chat_printf("(starting the built-in model: %s)\n\n", strrchr(model, '\\') ? strrchr(model, '\\') + 1 : model);
    set_status("Loading the model (the first start can take a minute)...");
}

static void llm_proc_stop(void)
{
    bp_stop(&g.lp);
    g.lp.state = BP_IDLE;
    probe_cancel(&g.probe_builtin);
    g.lp_state = LP_OFF;
}

/* Stops the server and lets the supervisor start it again (new settings, or File > Restart Model Server). */
static void llm_proc_reset(void)
{
    llm_proc_stop();
    g.lp_attempted = 0;
    g.lp_msg[0] = '\0';
}

/* Called every frame. Returns 1 when something on screen changed. */
static int llm_proc_supervise(void)
{
    uint64_t now = nb_now_ms();
    int changed = 0;
    if (g.settings.llm.provider != LLM_PROVIDER_BUILTIN) {
        if (g.lp_state != LP_OFF) llm_proc_stop();
        return 0;
    }
    if (g.lp.state == BP_RUNNING) bp_poll(&g.lp);
    if (g.lp.state == BP_EXITED && !g.lp_reported) {
        g.lp_reported = 1;
        g.lp_state = LP_FAILED;
        snprintf(g.lp_msg, sizeof g.lp_msg, "%s", g.lp.err);
        chat_printf("! %s\n(log: %s\\llm.log; File > Show Model Server Log, File > Restart Model Server to try again)\n\n", g.lp.err, g.data_dir);
        set_status("%s", g.lp.err);
        changed = 1;
    }
    if (probe_poll(&g.probe_builtin)) {
        if (g.lp_state == LP_CHECK) {
            if (g.probe_builtin.ok) { /* something is already answering on that port: use it, do not start another */
                g.lp_state = LP_READY;
                set_status("Model server already running on port %d.", g.settings.llm.port);
            } else {
                llm_proc_start();
            }
            changed = 1;
        } else if (g.lp_state == LP_STARTING && g.probe_builtin.ok) {
            g.lp_state = LP_READY;
            chat_printf("(the model is ready, loaded in %.0f s)\n\n", (double)(now - g.lp_started_ms) / 1000.0);
            set_status("Model ready.");
            changed = 1;
        }
    }
    if (g.lp_state == LP_STARTING && g.probe_builtin.state != PROBE_RUNNING && now >= g.lp_probe_at) {
        g.lp_probe_at = now + 1500u;
        probe_start_models(&g.probe_builtin, &g.settings.llm);
    }
    if (g.lp_state == LP_OFF && g.settings.builtin_autostart && !g.lp_attempted && now - g.start_ms > 600u) {
        g.lp_attempted = 1;
        g.lp_state = LP_CHECK;
        probe_start_models(&g.probe_builtin, &g.settings.llm);
        changed = 1;
    }
    return changed;
}

/* Reopens the program that was open last time, once its folder is the workspace again. */
static void maybe_reopen_last(void)
{
    if (g.ws.root[0] && !g.ws.program[0] && g.settings.last_program[0] && strcmp(g.ws.state, "loading") != 0 &&
        strcmp(g.ws.root, g.settings.last_root) == 0)
        ws_open_program(g.settings.last_program);
}

static void sui_detect(SettingsUi *u)
{
    u->ghidra_ok = bp_find_ghidra(u->d.ghidra_dir, u->ghidra_found, sizeof u->ghidra_found);
    if (!u->ghidra_ok) u->ghidra_found[0] = '\0';
    u->bridge_ok = bp_find_bridge_root(g.exe_dir, u->d.bridge_dir, u->bridge_found, sizeof u->bridge_found);
    if (!u->bridge_ok) u->bridge_found[0] = '\0';
    bp_find_python(u->d.python_cmd, u->bridge_found, u->python_found, sizeof u->python_found);
    {
        char runtime[520];
        if (!lp_find_runtime(g.exe_dir, g.data_dir, runtime, sizeof runtime)) runtime[0] = '\0';
        if (!lp_find_server(u->d.llama_server, runtime, u->server_found, sizeof u->server_found)) u->server_found[0] = '\0';
        if (!lp_find_model(u->d.model_path, runtime, u->model_found, sizeof u->model_found)) u->model_found[0] = '\0';
    }
    snprintf(u->detect_key, sizeof u->detect_key, "%s|%s|%s|%s|%s", u->d.ghidra_dir, u->d.python_cmd, u->d.bridge_dir, u->d.llama_server, u->d.model_path);
}

static const char *jstr_of(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsString(v) && v->valuestring ? v->valuestring : "";
}

static double jnum_of(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNumber(v) ? v->valuedouble : 0;
}

/* ---- AI agent ------------------------------------------------------------------ */

static void ag_log(void *ud, const char *text)
{
    (void)ud;
    tv_append(&g.chat, text, strlen(text));
}

#define THINK_MAX (400 * 1024) /* the thinking log keeps about this much; the oldest part goes first */

static void think_show(void)
{
    g.think_open = 1;
    if (g_ctx) {
        nk_window_show(g_ctx, "think", NK_SHOWN);
        nk_window_set_focus(g_ctx, "think");
    }
}

static void think_toggle(void)
{
    if (g.think_open) g.think_open = 0;
    else think_show();
}

/* Reasoning text from the main model, the reasoner or the summariser: one header per model turn and source. */
static void ag_thinking_cb(void *ud, const char *text, int source)
{
    static const char *const names[] = {"model", "reasoner", "summary writer"};
    unsigned turn = agent_turn(g.agent);
    (void)ud;
    if (source < 0 || source > 2) source = 0;
    if (!g.think_started || turn != g.think_turn || source != g.think_src) {
        tv_appendf(&g.think, "%s--- turn %u (%s) ---\n", g.think.len ? "\n" : "", turn, names[source]);
        g.think_turn = turn;
        g.think_src = source;
        g.think_started = 1;
    }
    tv_append(&g.think, text, strlen(text));
    if (g.think.len > THINK_MAX) { /* drop the oldest half, at a line start */
        size_t cut = g.think.len / 2;
        const char *nl = strchr(g.think.text + cut, '\n');
        if (nl) cut = (size_t)(nl - g.think.text) + 1;
        memmove(g.think.text, g.think.text + cut, g.think.len - cut + 1);
        g.think.len -= cut;
        g.think.version++;
    }
    if (!g.think_auto_opened) { /* the first time a model reasons, show where it goes */
        g.think_auto_opened = 1;
        think_show();
    }
}

/* Keeps the agent's reasoner in step with the settings: a second model on the same server, or none. */
static void reasoner_sync(void)
{
    LlmConfig cfg = g.settings.llm;
    if (!g.agent || !g.rllm) return;
    if (!g.settings.reasoner_model[0]) {
        agent_set_reasoner(g.agent, NULL);
        return;
    }
    snprintf(cfg.model, sizeof cfg.model, "%s", g.settings.reasoner_model);
    cfg.think = -1; /* let the server decide: this model is meant to think */
    if (!llm_busy(g.rllm)) *llm_config(g.rllm) = cfg;
    agent_set_reasoner(g.agent, g.rllm);
}

/* Tag = "<model turn>:<call id>": a reply from an earlier turn (cancelled run) is recognised and dropped. */
static int ag_exec(void *ud, const char *id, const char *method, cJSON *params)
{
    char tag[96];
    (void)ud;
    snprintf(tag, sizeof tag, "%u:%s", agent_turn(g.agent), id);
    return bridge_request(&g.bridge, BR_REQ_AGENT, method, params, tag) < 0 ? -1 : 0;
}

static void ag_approve_cb(void *ud, const char *id, const char *summary)
{
    (void)ud;
    snprintf(g.ag_id, sizeof g.ag_id, "%s", id);
    snprintf(g.ag_summary, sizeof g.ag_summary, "%s", summary);
    g.ag_awaiting = 1;
    set_status("The AI wants to %s - approve or deny it in the chat pane.", summary);
}

static void request_decompile_current(void)
{
    cJSON *p;
    if (!g.cur_addr[0] || !g.orig_code) return;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "address", g.cur_addr);
    if (bridge_request(&g.bridge, BR_REQ_DECOMPILE, "decompile", p, g.cur_addr) >= 0) g.decompiling = 1;
}

/* An AI edit went through in Ghidra: bring the names and the code on screen up to date. */
/* The function at `addr` is now called `name`: update the list and the heading. */
static void apply_rename_locally(const char *addr, const char *name)
{
    int i;
    for (i = 0; i < g.nfuncs && *addr; i++)
        if (strcmp(g.funcs[i].addr, addr) == 0) {
            snprintf(g.funcs[i].name, sizeof g.funcs[i].name, "%s", name);
            g.funcs_version++;
        }
    if (*addr && strcmp(g.cur_addr, addr) == 0) snprintf(g.cur_name, sizeof g.cur_name, "%s", name);
}

static void ag_changed_cb(void *ud, const AgentTool *t, const cJSON *args, const cJSON *result)
{
    (void)ud;
    (void)args;
    if (!strcmp(t->name, "rename_function")) apply_rename_locally(jstr_of(result, "address"), jstr_of(result, "new_name"));
    g.nw_stale = 1; /* a new entry in the edit history */
    request_decompile_current(); /* the bridge dropped its caches; the shown function may have changed */
}

static void ag_finished_cb(void *ud, const char *reason)
{
    (void)ud;
    g.ag_awaiting = 0;
    g.nw_stale = 1; /* the AI may have saved notes */
    /* forget a session-only "allow all" */
    agent_set_options(g.agent, g.settings.agent_auto_approve, g.settings.agent_max_steps);
    set_status("Agent: %s.", reason);
}

/* Starts an agent run. `shown` is what the chat pane prints; `text` is what the model gets. 0 on success. */
static int ag_begin(const char *shown, const char *text)
{
    LlmConfig *cfg = llm_config(g.llm);
    char ctx[600];
    if (!g.ws.program[0] || strcmp(g.ws.state, "ready") != 0) {
        set_status("Open a program first: the agent works on the open program.");
        return -1;
    }
    if (agent_state(g.agent) != AG_IDLE || llm_busy(g.llm)) {
        set_status("The AI is busy: wait for it to finish or press Cancel.");
        return -1;
    }
    snprintf(cfg->model, sizeof cfg->model, "%s", g.model);
    if (strcmp(g.settings.llm.model, g.model) != 0) {
        snprintf(g.settings.llm.model, sizeof g.settings.llm.model, "%s", g.model);
        settings_save(&g.settings, g.settings_file);
    }
    if (g.cur_addr[0]) snprintf(ctx, sizeof ctx, "open program %s; the user has %s (%s) selected in the code view", g.ws.program, g.cur_name, g.cur_addr);
    else snprintf(ctx, sizeof ctx, "open program %s; no function is selected", g.ws.program);
    agent_set_context(g.agent, ctx);
    agent_set_options(g.agent, g.settings.agent_auto_approve, g.settings.agent_max_steps);
    chat_printf(">> you (agent): %s\n", shown);
    if (agent_send(g.agent, text) == 0) {
        set_status("Agent: working...");
        return 0;
    }
    set_status("Agent: could not start (%s).", llm_last_error(g.llm)[0] ? llm_last_error(g.llm) : "busy");
    return -1;
}

static void ag_start_message(void)
{
    if (!g.prompt[0]) return;
    if (ag_begin(g.prompt, g.prompt) == 0) g.prompt[0] = '\0';
}

/* ---- notes, edit history and context-menu actions --------------------------------------- */

/* Tools > AI agent tools: what the model can call, in the chat pane. */
static void list_ai_tools(void)
{
    size_t i;
    char line[420];
    chat_printf("\n== AI agent tools (the model can call only these) ==\n");
    for (i = 0; i < agent_tool_count(); i++) {
        const AgentTool *t = agent_tool_at(i);
        const char *dot = t->description;
        int n;
        while ((dot = strchr(dot, '.')) != NULL && !(dot[1] == ' ' && dot[2] >= 'A' && dot[2] <= 'Z')) dot++; /* end of sentence, not "e.g." */
        n = dot ? (int)(dot - t->description) : (int)strlen(t->description);
        snprintf(line, sizeof line, "%-18s %.*s%s\n", t->name, n > 150 ? 150 : n, t->description,
                 !t->writes ? "" : (!strcmp(t->name, "rename_function") || !strcmp(t->name, "set_comment")
                                        ? "  [applied at once if safe, else asks you]" : "  [asks you first]"));
        tv_append(&g.chat, line, strlen(line));
    }
    chat_printf("%-18s %s\n", "consult_reasoner", g.settings.reasoner_model[0] ? "ask the second (reasoning) model  [on]" : "ask the second model  [off: set Settings > Reasoner]");
    chat_printf("Agent mode must be ticked to use them; Settings > AI agent controls approvals.\n\n");
}

/* ---- Auto-annotate: the bridge runs the batch; this window starts it, shows progress and lets you stop it ---- */

static void overview_request(void)
{
    cJSON *p;
    if (!bridge_is_connected(&g.bridge) || g.ov_pending || !g.program[0]) return;
    p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "budget_s", 8);
    if (bridge_request(&g.bridge, BR_REQ_OVERVIEW, "overview", p, g.program) >= 0) g.ov_pending = 1;
}

static void ann_reset(void)
{
    cJSON_Delete(g.ann_recent);
    g.ann_recent = NULL;
    memset(&g.ann_st, 0, sizeof g.ann_st);
    g.ann_inflight = g.ann_started = g.ann_was_running = 0;
    g.ann_msg[0] = '\0';
}

static void ann_init(void)
{
    annotate_options_defaults(&g.ann_opt);
    snprintf(g.ann_max, sizeof g.ann_max, "%d", g.ann_opt.max_functions);
    snprintf(g.ann_min, sizeof g.ann_min, "%d", g.ann_opt.min_size);
}

static void ann_request_status(void)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "last", 12);
    if (bridge_request(&g.bridge, BR_REQ_ANNOTATE, "annotate_status", p, "status") >= 0) g.ann_inflight = 1;
}

static void ann_start(void)
{
    char err[200];
    cJSON *p;
    if (!bridge_is_connected(&g.bridge) || !g.ws.program[0] || strcmp(g.ws.state, "ready") != 0) {
        snprintf(g.ann_msg, sizeof g.ann_msg, "Open a program first (it must have finished loading).");
        return;
    }
    g.ann_opt.max_functions = annotate_parse_count(g.ann_max, 25);
    g.ann_opt.min_size = annotate_parse_count(g.ann_min, 16);
    p = annotate_build_start(&g.settings.llm, &g.ann_opt, err, sizeof err);
    if (!p) {
        snprintf(g.ann_msg, sizeof g.ann_msg, "%s", err);
        return;
    }
    if (bridge_request(&g.bridge, BR_REQ_ANNOTATE, "annotate_start", p, "start") >= 0) {
        snprintf(g.ann_msg, sizeof g.ann_msg, "Starting...");
        g.ann_started = 1;
    }
}

static void ann_stop(void)
{
    if (bridge_request(&g.bridge, BR_REQ_ANNOTATE, "annotate_stop", NULL, "stop") >= 0) snprintf(g.ann_msg, sizeof g.ann_msg, "Stopping after the current function...");
}

static void ann_toggle(void)
{
    g.ann_open = !g.ann_open;
    if (g.ann_open && bridge_is_connected(&g.bridge)) ann_request_status();
}

/* While the window is open and a run is going, ask the bridge how far it is about once a second. */
static void ann_tick(void)
{
    if (!g.ann_open || g.ann_inflight || !bridge_is_connected(&g.bridge)) return;
    if ((annotate_is_running(&g.ann_st) || g.ann_started) && nb_now_ms() >= g.ann_next_ms) {
        g.ann_next_ms = nb_now_ms() + 1000u;
        ann_request_status();
    }
}

static void on_annotate_result(const char *tag, const JrResponse *resp)
{
    if (!strcmp(tag, "status")) g.ann_inflight = 0;
    if (resp->is_error) {
        snprintf(g.ann_msg, sizeof g.ann_msg, "%s", resp->message);
        if (!strcmp(tag, "start")) g.ann_started = 0;
        return;
    }
    if (!strcmp(tag, "start")) {
        snprintf(g.ann_msg, sizeof g.ann_msg, "Running. Every change is journaled; Edit > Undo Last Edit (or the Notes window) reverts it.");
        ann_request_status();
        return;
    }
    if (!strcmp(tag, "stop")) {
        ann_request_status();
        return;
    }
    {
        AnnStatus st;
        const cJSON *recent = cJSON_GetObjectItemCaseSensitive(resp->result, "recent");
        if (annotate_parse_status(resp->result, &st) != 0) return;
        g.ann_st = st;
        cJSON_Delete(g.ann_recent);
        g.ann_recent = cJSON_IsArray(recent) ? cJSON_Duplicate(recent, 1) : NULL;
        if (annotate_is_running(&st)) {
            g.ann_started = 0;
            g.ann_was_running = 1;
        } else if (g.ann_was_running || g.ann_started) { /* it just ended */
            g.ann_started = g.ann_was_running = 0;
            snprintf(g.ann_msg, sizeof g.ann_msg, "%s: %d renamed, %d proposed, %d abstained, %d failed.",
                     st.error[0] ? st.error : st.stopped[0] ? st.stopped : "done", st.renamed, st.proposed, st.abstained, st.failed);
            if (st.renamed > 0) { /* names changed: reload the list */
                funcs_reset();
                g.list_gen++;
                request_list_page(0);
                g.nw_stale = 1;
                overview_request(); /* the naming progress changed */
            }
        }
    }
}

/* ---- Agent activity: ask the bridge what an outside agent (Hermes through jix_mcp.py) has been doing ---- */

static void act_toggle(void)
{
    g.act_open = !g.act_open;
    g.act_next_ms = 0; /* look now */
}

/* Polls about twice a second while the window is open, and every few seconds while it is closed (so it can open itself the
 * first time an agent shows up). A poll is a few hundred bytes. */
static void act_tick(void)
{
    uint64_t now = nb_now_ms();
    if (g.act_inflight || g.act.unsupported || !g.act.calls || !bridge_is_connected(&g.bridge) || now < g.act_next_ms) return;
    g.act_next_ms = now + (g.act_open ? 500u : 2500u);
    if (bridge_request(&g.bridge, BR_REQ_ACTIVITY, "agent_activity_list", al_poll_params(&g.act), "list") >= 0) g.act_inflight = 1;
}

static void act_clear(void)
{
    al_forget(&g.act);
    g.act.sel[0] = '\0';
    if (bridge_request(&g.bridge, BR_REQ_ACTIVITY, "agent_activity_clear", NULL, "clear") >= 0) g.act_next_ms = 0;
}

static void act_on_response(const char *tag, const JrResponse *resp)
{
    int fresh, edits, notes;
    if (!strcmp(tag, "clear")) return;
    g.act_inflight = 0;
    if (resp->is_error) {
        if (resp->code == -32601) g.act.unsupported = 1; /* METHOD_NOT_FOUND: a bridge from before this feature */
        return;
    }
    if (al_apply(&g.act, resp->result) < 0) return;
    al_take(&g.act, &fresh, &edits, &notes);
    if (fresh > 0 && !g.act_open && !g.act_auto_opened) { /* the first sign of an agent: show the window, once */
        g.act_open = 1;
        g.act_auto_opened = 1;
    }
    if (edits > 0) { /* the agent changed names, comments or types: reload what is on screen */
        funcs_reset();
        g.list_gen++;
        request_list_page(0);
        g.nw_stale = 1;
        overview_request();
    } else if (notes > 0) {
        g.nw_stale = 1;
    }
}

/* ---- Bookmarks ---- */

static void bm_reload(void)
{
    char name[160];
    bm_file_name(g.program, name, sizeof name);
    snprintf(g.bm_file, sizeof g.bm_file, "%s\\%s", g.data_dir, name);
    bm_load(&g.bm, g.bm_file);
    g.bm_sel = -1;
}

static void bookmark_current(void)
{
    int r;
    if (!g.cur_addr[0]) {
        set_status("Select a function first.");
        return;
    }
    r = bm_toggle(&g.bm, g.cur_addr, g.cur_name);
    if (r < 0) set_status("Could not add the bookmark (the list is full).");
    else set_status(r ? "Bookmarked %s." : "Removed the bookmark of %s.", g.cur_name);
    if (g.bm_file[0] && bm_save(&g.bm, g.bm_file) != 0) set_status("Could not save bookmarks to %s.", g.bm_file);
}

/* Run an analysis tool on the selected function and print it in the AI pane. */
static void scan_current(const char *title, const char *tool, const char *fmt)
{
    char args[300];
    if (!g.cur_addr[0]) {
        set_status("Select a function first.");
        return;
    }
    snprintf(args, sizeof args, fmt, g.cur_addr);
    run_scan(title, tool, args);
}

/* Analyze menu: the app runs an analysis tool itself and prints the answer in the chat pane (no model involved). */
static void run_scan(const char *title, const char *tool, const char *args_json)
{
    cJSON *p, *args;
    if (!bridge_is_connected(&g.bridge)) {
        set_status("Not connected to the bridge.");
        return;
    }
    p = cJSON_CreateObject();
    args = cJSON_Parse(args_json);
    cJSON_AddStringToObject(p, "tool", tool);
    cJSON_AddItemToObject(p, "arguments", args ? args : cJSON_CreateObject());
    if (bridge_request(&g.bridge, BR_REQ_TOOL, "tool_call", p, title) >= 0) set_status("%s: working...", title);
}

static void on_scan_result(const char *title, const JrResponse *resp)
{
    if (resp->is_error) {
        chat_printf("\n== %s ==\n%s\n", title, resp->message);
        set_status("%s: %s", title, resp->message);
        return;
    }
    chat_printf("\n== %s ==\n", title);
    {
        const char *text = jstr_of(resp->result, "text");
        tv_append(&g.chat, text, strlen(text));
    }
    chat_printf("\n");
    set_status("%s: done (see the AI pane).", title);
}

static void nw_clear(void)
{
    cJSON_Delete(g.nw_notes);
    cJSON_Delete(g.nw_journal);
    g.nw_notes = g.nw_journal = NULL;
    g.nw_stale = 1;
    g.nw_msg[0] = '\0';
}

static void nw_request(void)
{
    cJSON *p;
    if (!bridge_is_connected(&g.bridge) || !g.ws.program[0] || strcmp(g.ws.state, "ready") != 0) return;
    p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "limit", 100);
    if (g.nw_filter[0]) cJSON_AddStringToObject(p, "filter", g.nw_filter);
    bridge_request(&g.bridge, BR_REQ_NOTES, "notes_list", p, "");
    p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "limit", 100);
    bridge_request(&g.bridge, BR_REQ_JOURNAL, "journal_list", p, "");
    g.nw_stale = 0;
}

static void notes_toggle(void)
{
    if (g.nw_open) {
        g.nw_open = 0;
        return;
    }
    g.nw_open = 1;
    g.nw_stale = 1;
    if (g_ctx) {
        nk_window_show(g_ctx, "notes", NK_SHOWN);
        nk_window_set_focus(g_ctx, "notes");
    }
}

static void request_report(void)
{
    if (!bridge_is_connected(&g.bridge) || !g.ws.program[0] || strcmp(g.ws.state, "ready") != 0) {
        set_status("Open a program first.");
        return;
    }
    if (bridge_request(&g.bridge, BR_REQ_REPORT, "report", NULL, "") >= 0) set_status("Building the report...");
}

static void request_undo(int id)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "id", id);
    if (bridge_request(&g.bridge, BR_REQ_UNDO, "journal_undo", p, "") < 0) set_status("Not connected to the Ghidra bridge.");
}

static void undo_last_edit(void)
{
    cJSON *p;
    if (!bridge_is_connected(&g.bridge)) return;
    p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "limit", 100);
    bridge_request(&g.bridge, BR_REQ_JOURNAL, "journal_list", p, "undo-last"); /* then undoes the newest live entry */
}

enum { CTX_NONE, CTX_OPEN, CTX_EXPLAIN, CTX_NAME, CTX_CALLERS, CTX_CALLEES, CTX_COPY, CTX_BOOKMARK };

/* A context-menu choice on function `idx`: the app gathers the facts itself; the model only explains or names. */
static void ctx_process(void)
{
    int act = g.ctx_act, idx = g.ctx_idx;
    char tag[96];
    cJSON *p;
    if (!act) return;
    g.ctx_act = CTX_NONE;
    if (idx < 0 || idx >= g.nfuncs) return;
    if (act == CTX_OPEN) {
        select_function(idx);
        return;
    }
    if (act == CTX_BOOKMARK) {
        int r = bm_toggle(&g.bm, g.funcs[idx].addr, g.funcs[idx].name);
        if (r < 0) set_status("Could not add the bookmark (the list is full).");
        else set_status(r ? "Bookmarked %s." : "Removed the bookmark of %s.", g.funcs[idx].name);
        if (g.bm_file[0]) bm_save(&g.bm, g.bm_file);
        return;
    }
    if (act == CTX_COPY) {
        copy_to_clipboard(g.funcs[idx].addr);
        set_status("Copied %s.", g.funcs[idx].addr);
        return;
    }
    if ((act == CTX_EXPLAIN || act == CTX_NAME) && (agent_state(g.agent) != AG_IDLE || llm_busy(g.llm))) {
        set_status("The AI is busy: wait for it to finish or press Cancel.");
        return;
    }
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "function", g.funcs[idx].addr);
    if (act == CTX_EXPLAIN || act == CTX_NAME) {
        cJSON_AddNumberToObject(p, "max_lines", 120);
        snprintf(tag, sizeof tag, "%s:%s", act == CTX_EXPLAIN ? "explain" : "name", g.funcs[idx].addr);
        if (bridge_request(&g.bridge, BR_REQ_ACTION, "analyze_function", p, tag) >= 0) set_status("Gathering facts about %s...", g.funcs[idx].name);
    } else {
        cJSON_AddStringToObject(p, "direction", act == CTX_CALLERS ? "callers" : "callees");
        cJSON_AddNumberToObject(p, "limit", 100);
        snprintf(tag, sizeof tag, "%s:%s", act == CTX_CALLERS ? "callers" : "callees", g.funcs[idx].addr);
        bridge_request(&g.bridge, BR_REQ_ACTION, "function_refs", p, tag);
    }
}

/* The facts for a context-menu action arrived. */
static void on_action_result(const char *tag, const cJSON *result)
{
    const char *colon = strchr(tag, ':');
    char what[16], shown[160];
    const AgentTool *tool;
    char *evidence, *text;
    size_t n;
    if (!colon || (size_t)(colon - tag) >= sizeof what) return;
    snprintf(what, sizeof what, "%.*s", (int)(colon - tag), tag);
    if (!strcmp(what, "callers") || !strcmp(what, "callees")) {
        tool = agent_tool_find(!strcmp(what, "callers") ? "get_callers" : "get_callees");
        evidence = agent_format(tool, result);
        if (evidence) {
            tv_append(&g.chat, "\n", 1);
            tv_append(&g.chat, evidence, strlen(evidence));
            tv_append(&g.chat, "\n", 1);
            free(evidence);
        }
        return;
    }
    evidence = agent_format(agent_tool_find("analyze_function"), result);
    if (!evidence) return;
    n = strlen(evidence) + 700;
    text = (char *)malloc(n);
    if (!text) {
        free(evidence);
        return;
    }
    if (!strcmp(what, "explain")) {
        snprintf(shown, sizeof shown, "explain %s (%s)", jstr_of(result, "name"), colon + 1);
        snprintf(text, n,
                 "Explain what the function %s at %s does, in a short paragraph for a reverse engineer. The app already "
                 "gathered the facts below; call more tools only if they are not enough. Then save a one-line summary with "
                 "save_note.\n\n[Facts gathered by the app]\n%s",
                 jstr_of(result, "name"), colon + 1, evidence);
    } else {
        snprintf(shown, sizeof shown, "suggest a name for %s (%s)", jstr_of(result, "name"), colon + 1);
        snprintf(text, n,
                 "Suggest a clear snake_case name for the function %s at %s, using the facts below. If you are confident, "
                 "rename it with rename_function (it is applied at once while it still has a generated name), add a "
                 "plate comment saying what it does, and save a one-line summary with save_note.\n\n[Facts gathered by "
                 "the app]\n%s",
                 jstr_of(result, "name"), colon + 1, evidence);
    }
    g.settings.agent_mode = 1; /* the chat pane's Send button now talks to the agent */
    ag_begin(shown, text);
    free(text);
    free(evidence);
}

/* Button presses only record the answer; it is applied between frames. */
static void ag_process_answer(void)
{
    int m = g.ag_answer;
    if (!m) return;
    g.ag_answer = 0;
    if (!g.ag_awaiting) return;
    g.ag_awaiting = 0;
    if (m == 3) agent_set_options(g.agent, 1, g.settings.agent_max_steps); /* allow all for the rest of this run */
    agent_approve(g.agent, g.ag_id, m != 2);
}

/* ---- LLM runs ----------------------------------------------------------- */

static void acc_reset(void)
{
    g.acc_len = 0;
    if (g.assistant_acc) g.assistant_acc[0] = '\0';
}

static void acc_add(const char *s)
{
    size_t n = strlen(s);
    if (g.acc_len + n + 1 > g.acc_cap) {
        size_t nc = g.acc_cap ? g.acc_cap : 1024;
        char *p;
        while (nc < g.acc_len + n + 1) nc *= 2;
        p = (char *)realloc(g.assistant_acc, nc);
        if (!p) return;
        g.assistant_acc = p;
        g.acc_cap = nc;
    }
    memcpy(g.assistant_acc + g.acc_len, s, n + 1);
    g.acc_len += n;
}

static void history_push(const char *role, const char *content)
{
    cJSON *m = cJSON_CreateObject();
    cJSON_AddStringToObject(m, "role", role);
    cJSON_AddStringToObject(m, "content", content);
    cJSON_AddItemToArray(g.history, m);
    while (cJSON_GetArraySize(g.history) > HISTORY_MAX) cJSON_DeleteItemFromArray(g.history, 0);
}

/* tool != NULL: structured MCP tool run. tool == NULL: free-form question in g.prompt. */
static void start_run(const McpTool *tool)
{
    LlmConfig *cfg = llm_config(g.llm);
    cJSON *msgs;
    int truncated = 0;
    if (!g.orig_code) {
        set_status("Select a function and wait for it to decompile first.");
        return;
    }
    if (llm_busy(g.llm)) return;
    snprintf(cfg->model, sizeof cfg->model, "%s", g.model);
    if (strcmp(g.settings.llm.model, g.model) != 0) {
        snprintf(g.settings.llm.model, sizeof g.settings.llm.model, "%s", g.model);
        settings_save(&g.settings, g.settings_file);
    }
    msgs = mcp_build_messages(tool, g.cur_name, g.cur_addr, g.orig_code, (size_t)cfg->num_ctx * 2, &truncated);
    if (!msgs) {
        set_status("Out of memory building the prompt.");
        return;
    }
    if (!tool) {
        cJSON *h;
        if (!g.prompt[0]) {
            cJSON_Delete(msgs);
            return;
        }
        cJSON_ArrayForEach(h, g.history) cJSON_AddItemToArray(msgs, cJSON_Duplicate(h, 1));
        {
            cJSON *m = cJSON_CreateObject();
            cJSON_AddStringToObject(m, "role", "user");
            cJSON_AddStringToObject(m, "content", g.prompt);
            cJSON_AddItemToArray(msgs, m);
        }
    }
    if (llm_start(g.llm, msgs, tool) < 0) {
        chat_printf("! %s\n\n", llm_last_error(g.llm));
        set_status("LLM: %s", llm_last_error(g.llm));
        return;
    }
    g.run_tool = tool;
    g.run_active = 1;
    g.reasoning = 0;
    snprintf(g.run_addr, sizeof g.run_addr, "%s", g.cur_addr);
    snprintf(g.run_name, sizeof g.run_name, "%s", g.cur_name);
    acc_reset();
    if (tool) {
        chat_printf(">> %s on %s\n", tool->name, g.cur_name);
    } else {
        chat_printf(">> you: %s\n", g.prompt);
        history_push("user", g.prompt);
        g.prompt[0] = '\0';
    }
    if (truncated) chat_printf("(listing truncated to fit the %d-token context)\n", cfg->num_ctx);
    set_status("LLM: waiting for %s (first request may load the model)...", cfg->model);
}

static void trace_call(const char *tool, const cJSON *args)
{
    char *line;
    if (!g.trace) return;
    line = mcp_tools_call_request(++g.trace_id, tool, cJSON_Duplicate(args, 1));
    if (line) {
        fputs(line, g.trace);
        fflush(g.trace);
        free(line);
    }
}

static void on_tool_call(const LlmEvent *ev)
{
    char err[160];
    if (!g.run_tool || strcmp(ev->tool_name, g.run_tool->name) != 0) {
        chat_printf("! model called unexpected tool '%s'\n", ev->tool_name);
        return;
    }
    trace_call(ev->tool_name, ev->args);
    if (strcmp(ev->tool_name, TOOL_REFACTOR) == 0) {
        RefactorResult r;
        int i;
        if (analysis_parse_refactor(ev->args, &r, err, sizeof err) < 0) {
            chat_printf("! unusable result: %s\n", err);
            return;
        }
        analysis_free_refactor(&g.refactor);
        g.refactor = r;
        g.has_refactor = 1;
        snprintf(g.refactor_addr, sizeof g.refactor_addr, "%s", g.run_addr);
        if (ev->from_fallback) chat_printf("(model answered in plain text; result recovered)\n");
        chat_printf("\nSummary: %s\n", r.summary[0] ? r.summary : "(none)");
        for (i = 0; i < r.n_renames; i++)
            chat_printf("  %s -> %s%s%s\n", r.renames[i].old_name, r.renames[i].new_name,
                        r.renames[i].reason[0] ? "  : " : "", r.renames[i].reason);
        chat_printf("Refactored code ready: use [Inject refactored code].\n");
    } else {
        OverflowResult r;
        int i;
        if (analysis_parse_overflow(ev->args, &r, err, sizeof err) < 0) {
            chat_printf("! unusable result: %s\n", err);
            return;
        }
        analysis_free_overflow(&g.overflow);
        g.overflow = r;
        g.has_overflow = 1;
        snprintf(g.overflow_addr, sizeof g.overflow_addr, "%s", g.run_addr);
        if (ev->from_fallback) chat_printf("(model answered in plain text; result recovered)\n");
        chat_printf("\n%d finding(s). %s\n", r.n, r.summary);
        for (i = 0; i < r.n; i++) {
            chat_printf("[%s] line %d - %s: %s\n", severity_name(r.items[i].severity), r.items[i].line,
                        r.items[i].type, r.items[i].description);
            if (r.items[i].suggestion[0]) chat_printf("    fix: %s\n", r.items[i].suggestion);
        }
        if (r.n) chat_printf("Use [Inject annotations] to insert them as comments.\n");
    }
}

static void on_llm_event(LlmEvent *ev)
{
    if (g.agent && agent_owns_llm(g.agent)) { /* the agent owns this run */
        agent_on_llm_event(g.agent, ev);
        return;
    }
    switch (ev->type) {
    case LLM_EV_THINKING:
        if (!g.reasoning) set_status("LLM: reasoning...");
        g.reasoning = 1;
        break;
    case LLM_EV_TOKEN:
        if (g.reasoning || g.status[0] == 'L') set_status("LLM: streaming...");
        g.reasoning = 0;
        tv_append(&g.chat, ev->text, strlen(ev->text));
        if (!g.run_tool) acc_add(ev->text);
        break;
    case LLM_EV_TOOL_CALL:
        on_tool_call(ev);
        break;
    case LLM_EV_DONE:
        if (!g.run_tool && g.acc_len) history_push("assistant", g.assistant_acc);
        chat_printf("\n\n");
        g.run_active = 0;
        set_status("LLM: done.");
        break;
    case LLM_EV_ERROR:
        chat_printf("\n! %s\n\n", ev->text);
        g.run_active = 0;
        set_status("LLM: %s", ev->text);
        break;
    }
}

/* ---- bridge events ------------------------------------------------------ */

static void on_bridge_event(BrEvent *ev)
{
    switch (ev->type) {
    case BR_EV_CONNECTED:
        set_status("Bridge connected.");
        g.act.unsupported = 0;
        g.act_inflight = 0;
        g.act_next_ms = 0;
        g.ws.pending_open[0] = '\0';
        ws_request_status("sync");
        break;
    case BR_EV_DISCONNECTED:
        if (g.agent && agent_state(g.agent) == AG_TOOLS && agent_waiting_call(g.agent)[0]) /* its request is lost */
            agent_bridge_error(g.agent, agent_waiting_call(g.agent), "the Ghidra bridge disconnected");
        g.decompiling = 0;
        g.ann_inflight = 0;
        g.act_inflight = 0;
        g.ws.polling = g.ws.poll_inflight = 0;
        set_status("Bridge disconnected: %s (retrying)", ev->msg);
        break;
    case BR_EV_RESPONSE:
        if (ev->kind == BR_REQ_ACTIVITY) {
            act_on_response(ev->tag, &ev->resp);
            break;
        }
        if (ev->kind == BR_REQ_MAP) {
            mv_on_response(&g.mv, ev->tag, &ev->resp);
            break;
        }
        if (ev->kind == BR_REQ_AGENT) {
            char *colon;
            unsigned serial = (unsigned)strtoul(ev->tag, &colon, 10);
            if (g.agent && *colon == ':' && serial == agent_turn(g.agent)) { /* else: from a cancelled turn */
                if (ev->resp.is_error) agent_bridge_error(g.agent, colon + 1, ev->resp.message);
                else agent_bridge_result(g.agent, colon + 1, ev->resp.result);
            }
            break;
        }
        if (ev->kind == BR_REQ_NOTES || ev->kind == BR_REQ_JOURNAL) {
            if (ev->resp.is_error) {
                snprintf(g.nw_msg, sizeof g.nw_msg, "%s", ev->resp.message);
                break;
            }
            if (ev->kind == BR_REQ_NOTES) {
                cJSON_Delete(g.nw_notes);
                g.nw_notes = cJSON_Duplicate(ev->resp.result, 1);
            } else {
                const cJSON *e;
                cJSON_Delete(g.nw_journal);
                g.nw_journal = cJSON_Duplicate(ev->resp.result, 1);
                if (!strcmp(ev->tag, "undo-last")) {
                    int found = 0;
                    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(ev->resp.result, "entries"))
                    {
                        if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(e, "undone"))) {
                            request_undo((int)cJSON_GetObjectItemCaseSensitive(e, "id")->valuedouble);
                            found = 1;
                            break;
                        }
                    }
                    if (!found) set_status("Nothing to undo.");
                }
            }
            break;
        }
        if (ev->kind == BR_REQ_UNDO) {
            if (ev->resp.is_error) {
                snprintf(g.nw_msg, sizeof g.nw_msg, "Could not undo: %s", ev->resp.message);
                set_status("Could not undo: %s", ev->resp.message);
            } else {
                const char *kind = jstr_of(ev->resp.result, "kind");
                if (!strcmp(kind, "rename_function")) apply_rename_locally(jstr_of(ev->resp.result, "address"), jstr_of(ev->resp.result, "restored"));
                request_decompile_current();
                snprintf(g.nw_msg, sizeof g.nw_msg, "Undone.");
                set_status("Edit undone.");
                g.nw_stale = 1;
            }
            break;
        }
        if (ev->kind == BR_REQ_NOTE_DEL) {
            g.nw_stale = 1;
            break;
        }
        if (ev->kind == BR_REQ_REPORT) {
            if (ev->resp.is_error) {
                set_status("Report failed: %s", ev->resp.message);
            } else {
                const char *md = jstr_of(ev->resp.result, "markdown");
                free(g.report_text);
                g.report_text = dup_str(md);
                if (g.report_text) g.ws.action = ACT_SAVE_REPORT;
            }
            break;
        }
        if (ev->kind == BR_REQ_TOOL) {
            on_scan_result(ev->tag, &ev->resp);
            break;
        }
        if (ev->kind == BR_REQ_GRAPH) {
            const char *colon = strchr(ev->tag, ':');
            int callers = !strncmp(ev->tag, "callers", 7);
            g.cg_inflight--;
            if (!colon || strcmp(colon + 1, g.cg_for) != 0 || ev->resp.is_error) break; /* for a function we have since left */
            if (callers) {
                cJSON_Delete(g.cg_callers);
                g.cg_callers = cJSON_Duplicate(ev->resp.result, 1);
            } else {
                cJSON_Delete(g.cg_callees);
                g.cg_callees = cJSON_Duplicate(ev->resp.result, 1);
            }
            break;
        }
        if (ev->kind == BR_REQ_OVERVIEW) {
            if (strcmp(ev->tag, g.program) != 0) break; /* for a program we have since left */
            g.ov_pending = 0;
            if (!ev->resp.is_error) {
                cJSON_Delete(g.overview);
                g.overview = cJSON_Duplicate(ev->resp.result, 1);
            }
            break;
        }
        if (ev->kind == BR_REQ_ANNOTATE) {
            on_annotate_result(ev->tag, &ev->resp);
            break;
        }
        if (ev->kind == BR_REQ_ACTION) {
            if (ev->resp.is_error) set_status("%s", ev->resp.message);
            else on_action_result(ev->tag, ev->resp.result);
            break;
        }
        if (ev->kind == BR_REQ_WS_STATUS) {
            if (!strcmp(ev->tag, "poll")) g.ws.poll_inflight = 0;
            if (ev->resp.is_error) {
                set_status("Workspace status failed: %s", ev->resp.message);
            } else {
                ws_apply_status(ev->resp.result);
                if (!strcmp(ev->tag, "sync") && !g.ws.root[0]) { /* fresh bridge: reopen where we left off */
                    const char *folder = g.ws.start_folder[0] ? g.ws.start_folder
                                         : g.ws.recent.n ? g.ws.recent.paths[0] : "";
                    if (*folder) ws_open_folder(folder);
                    else set_status("Bridge connected. Open a folder with File > Open Folder (Ctrl+O).");
                } else if (!strcmp(ev->tag, "sync") && !g.ws.program[0] && g.ws.root[0]) {
                    set_status("Workspace: %s", g.ws.root);
                    maybe_reopen_last();
                }
            }
        } else if (ev->kind == BR_REQ_WS_OPEN) {
            if (ev->resp.is_error) {
                g.ws.pending_open[0] = '\0';
                set_status("Open folder failed: %s", ev->resp.message);
                if (ev->resp.code == -32001) { /* folder is gone: drop it from the recent list */
                    recent_remove(&g.ws.recent, g.ws.opening);
                    recent_save(&g.ws.recent, g.ws.recent_file);
                }
            } else {
                ws_apply_status(ev->resp.result);
                if (g.ws.pending_open[0]) {
                    ws_open_program(g.ws.pending_open);
                    g.ws.pending_open[0] = '\0';
                } else {
                    set_status("Workspace: %s", g.ws.root);
                    maybe_reopen_last();
                }
            }
        } else if (ev->kind == BR_REQ_WS_PROGRAM) {
            if (ev->resp.is_error) set_status("%s", ev->resp.message);
            else ws_apply_status(ev->resp.result);
        } else if (ev->kind == BR_REQ_WS_LIST) {
            if (ev->resp.is_error) {
                set_status("File list failed: %s", ev->resp.message);
            } else {
                const cJSON *files = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "files");
                const cJSON *trunc = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "truncated");
                const cJSON *f;
                ws_files_reset();
                cJSON_ArrayForEach(f, files)
                {
                    const cJSON *p = cJSON_GetObjectItemCaseSensitive(f, "path");
                    const cJSON *sz = cJSON_GetObjectItemCaseSensitive(f, "size");
                    if (cJSON_IsString(p) && p->valuestring)
                        ws_files_add(p->valuestring, cJSON_IsNumber(sz) && sz->valuedouble > 0 ? (unsigned long long)sz->valuedouble : 0);
                }
                g.ws.truncated = cJSON_IsTrue(trunc);
            }
        } else if (ev->kind == BR_REQ_INFO && !ev->resp.is_error) {
            const cJSON *n = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "name");
            if (cJSON_IsString(n)) snprintf(g.program, sizeof g.program, "%s", n->valuestring);
            bm_reload();
            overview_request();
        } else if (ev->kind == BR_REQ_LIST) {
            char tag[16];
            list_tag(tag, sizeof tag);
            if (strcmp(ev->tag, tag) != 0) break; /* page of a program we have since left */
            if (ev->resp.is_error) {
                set_status("Symbol list failed: %s", ev->resp.message);
            } else {
                const cJSON *fns = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "functions");
                const cJSON *total = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "total");
                const cJSON *f;
                int got = 0;
                cJSON_ArrayForEach(f, fns)
                {
                    const cJSON *nm = cJSON_GetObjectItemCaseSensitive(f, "name");
                    const cJSON *ad = cJSON_GetObjectItemCaseSensitive(f, "address");
                    const cJSON *sz = cJSON_GetObjectItemCaseSensitive(f, "size");
                    if (cJSON_IsString(nm) && cJSON_IsString(ad))
                        funcs_add(nm->valuestring, ad->valuestring,
                                  cJSON_IsNumber(sz) && sz->valuedouble > 0 ? (unsigned)sz->valuedouble : 0);
                    got++;
                }
                g.funcs_total = cJSON_IsNumber(total) ? total->valueint : g.nfuncs;
                g.funcs_version++;
                if (got > 0 && g.nfuncs < g.funcs_total)
                    request_list_page(g.nfuncs);
                else
                    set_status("Loaded %d functions from %s.", g.nfuncs, g.program[0] ? g.program : "program");
            }
        } else if (ev->kind == BR_REQ_DECOMPILE) {
            if (strcmp(ev->tag, g.cur_addr) != 0) break; /* stale: user already moved on */
            g.decompiling = 0;
            if (ev->resp.is_error) {
                char buf[320];
                snprintf(buf, sizeof buf, "Decompilation failed:\n%s", ev->resp.message);
                show_code(buf, VIEW_ORIGINAL);
            } else {
                const cJSON *code = cJSON_GetObjectItemCaseSensitive(ev->resp.result, "code");
                if (cJSON_IsString(code) && code->valuestring) {
                    free(g.orig_code);
                    g.orig_code = analysis_normalize_text(code->valuestring);
                    if (g.orig_code) show_code(g.orig_code, VIEW_ORIGINAL);
                }
            }
        }
        break;
    }
}

static int pump_network(void)
{
    BrEvent be;
    LlmEvent le;
    int n = 0;
    while (n < 32 && bridge_poll(&g.bridge, &be)) {
        on_bridge_event(&be);
        bridge_event_free(&be);
        n++;
    }
    while (n < 256 && llm_poll(g.llm, &le)) {
        on_llm_event(&le);
        llm_event_free(&le);
        n++;
    }
    while (g.rllm && n < 384 && llm_poll(g.rllm, &le)) {
        if (g.agent) agent_on_reasoner_event(g.agent, &le);
        llm_event_free(&le);
        n++;
    }
    if (probe_poll(&g.probe_bridge)) n++;
    if (probe_poll(&g.probe_model)) n++;
    if (g.run_active && !llm_busy(g.llm)) g.run_active = 0;
    return n;
}

/* ---- drawing ------------------------------------------------------------ */

static struct nk_color line_color(const char *s, int n)
{
    int i = 0;
    while (i < n && s[i] == ' ') i++;
    if (n - i >= 5 && s[i] == '/' && s[i + 1] == '*' && s[i + 3] == '[') {
        if (s[i + 4] == 'C') return nk_rgb(255, 95, 95);
        if (s[i + 4] == 'H') return nk_rgb(255, 160, 70);
        if (s[i + 4] == 'M') return nk_rgb(235, 205, 90);
        if (s[i + 4] == 'L') return nk_rgb(130, 205, 130);
    }
    if (n - i >= 2 && ((s[i] == '/' && (s[i + 1] == '/' || s[i + 1] == '*')) || s[i] == '*'))
        return nk_rgb(110, 160, 90);
    if (n - i >= 2 && s[i] == '>' && s[i + 1] == '>') return nk_rgb(120, 180, 255);
    if (n - i >= 2 && s[i] == '<' && s[i + 1] == '<') return nk_rgb(140, 175, 140); /* a tool's answer (agent) */
    if (n - i >= 1 && s[i] == '!') return nk_rgb(255, 110, 110);
    return nk_rgb(220, 220, 220);
}

static int code_row_height(const struct nk_context *ctx)
{
    return (int)ctx->style.font->height + 2;
}

/* `follow` (a pointer to the version last scrolled to) keeps the view at the end while text streams in. The offset must be
 * the real end of the content: one past it makes the list view start beyond the last row and draw nothing that frame,
 * which showed as flicker on every chunk. */
static void draw_lines(struct nk_context *ctx, TextView *tv, const char *id, float height, float width, unsigned *follow)
{
    static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
    struct nk_list_view v;
    const struct nk_user_font *font = ctx->style.font;
    float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) /
               (float)(sizeof sample - 1);
    int cols = cw > 1.0f ? (int)((width - 30.0f) / cw) : 80;
    int row_h = code_row_height(ctx);
    float old_sp = ctx->style.window.spacing.y;
    tv_layout(tv, cols);
    if (follow && *follow != (unsigned)tv->version) {
        float view = (height > 40 ? height : 40) - 6.0f;
        float end = (float)tv->nlines * (float)row_h - view;
        nk_group_set_scroll(ctx, id, 0, (nk_uint)(end > 0 ? end : 0));
        *follow = (unsigned)tv->version;
    }
    nk_layout_row_dynamic(ctx, height > 40 ? height : 40, 1);
    ctx->style.window.spacing.y = 0; /* dense rows for code/log text */
    if (nk_list_view_begin(ctx, &v, id, NK_WINDOW_BORDER, row_h, tv->nlines)) {
        int i;
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < tv->nlines; i++) {
            int head = i; /* wrapped continuation rows take the colour of the row they continue */
            const char *s = tv->text + tv->start[i], *hs;
            while (head > 0 && tv->cont[head]) head--;
            hs = tv->text + tv->start[head];
            nk_text_colored(ctx, s, (int)tv->length[i], NK_TEXT_LEFT, line_color(hs, (int)tv->length[head]));
        }
        nk_list_view_end(&v);
    }
    ctx->style.window.spacing.y = old_sp;
}

#define TAB_ROW_H(row_h, sp) ((float)(row_h) + 4 + (sp)) /* the Files/Functions switch above each list */

static void pane_functions(struct nk_context *ctx, int row_h);
static void pane_bookmarks(struct nk_context *ctx, int row_h);

static void shorten_left(const char *s, char *buf, size_t n, size_t keep)
{
    size_t len = strlen(s);
    if (len <= keep) snprintf(buf, n, "%s", s);
    else snprintf(buf, n, "...%s", s + len - (keep - 3));
}

static void pane_files(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    struct nk_list_view v;
    char title[WS_PATH_MAX + 64], base[WS_PATH_MAX];
    float sp = ctx->style.window.spacing.y;
    int loading = strcmp(g.ws.state, "loading") == 0;

    if (!g.ws.root[0]) {
        int i;
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        nk_label(ctx, "No folder open.", NK_TEXT_LEFT);
        nk_label(ctx, "Open a folder of binaries to browse", NK_TEXT_LEFT);
        nk_label(ctx, "them and switch between programs.", NK_TEXT_LEFT);
        nk_layout_row_dynamic(ctx, (float)row_h + 6, 1);
        if (nk_button_label(ctx, "Open Folder...  (Ctrl+O)")) g.ws.action = ACT_OPEN_FOLDER;
        if (nk_button_label(ctx, "Open File...")) g.ws.action = ACT_OPEN_FILE;
        if (g.ws.recent.n) {
            nk_layout_row_dynamic(ctx, (float)row_h + 6, 1);
            nk_label(ctx, "Recent folders:", NK_TEXT_LEFT);
            for (i = 0; i < g.ws.recent.n; i++) {
                char label[80];
                shorten_left(g.ws.recent.paths[i], label, sizeof label, 44);
                if (nk_button_label(ctx, label)) ws_open_folder(g.ws.recent.paths[i]);
            }
        }
        return;
    }

    ws_basename(g.ws.root, base, sizeof base);
    snprintf(title, sizeof title, "%s: %d / %d files%s", base, g.ws.nfiltered, g.ws.nfiles,
             g.ws.truncated ? " (truncated)" : "");
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    nk_label(ctx, title, NK_TEXT_LEFT);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.ws.filter, sizeof g.ws.filter, nk_filter_default);
    if (strcmp(g.ws.filter, g.ws.filter_applied) != 0 || g.ws.filter_version != g.ws.files_version) ws_rebuild_filter();

    if (g.ws.nfiles == 0 && !loading) { /* an empty list is usually the "binaries only" filter, not an empty folder */
        nk_layout_row_dynamic(ctx, 5.0f * (float)row_h, 1);
        nk_label_wrap(ctx, "No programs found here. This list shows program files only (exe, dll, sys, so, apk, dex, jar, "
                           "...). View > Show all file types lists everything in the folder.");
    }
    nk_layout_row_dynamic(ctx, r.h - 2 * ((float)row_h + sp) - TAB_ROW_H(row_h, sp) - 28 - (g.ws.nfiles == 0 && !loading ? 5.0f * (float)row_h + sp : 0), 1);
    if (nk_list_view_begin(ctx, &v, "filelist", NK_WINDOW_BORDER, row_h, g.ws.nfiltered)) {
        int i;
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < g.ws.nfiltered; i++) {
            const WsFile *f = &g.ws.files[g.ws.filtered[i]];
            int open = strcmp(f->path, g.ws.program) == 0, busy = loading && strcmp(f->path, g.ws.loading) == 0;
            int sel = open || busy;
            char label[260], size[24];
            ws_format_size(f->size, size, sizeof size);
            snprintf(label, sizeof label, "%s%s  (%s)", busy ? "[loading] " : "", f->path, size);
            if (nk_selectable_label(ctx, label, NK_TEXT_LEFT, &sel) && sel) {
                if (loading) set_status("Still opening %s; wait for it to finish.", g.ws.loading);
                else if (!open) ws_open_program(f->path);
                else g.ws.tab = TAB_FUNCTIONS;
            }
        }
        nk_list_view_end(&v);
    }
}

static void pane_map(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    float sp = ctx->style.window.spacing.y;
    MapUiOut out;
    memset(&out, 0, sizeof out);
    mapui_pane(ctx, row_h, &g.mv, r.h - TAB_ROW_H(row_h, sp) - 18, &out);
    if (out.go_addr[0]) {
        int idx = find_func_by_addr(out.go_addr);
        if (idx >= 0) select_function(idx);
        else set_status("%s is not in the function list (Ghidra may not list it as a function).", out.go_addr);
    }
    if (out.open_summaries) g.mv_sum_open = 1;
}

static void pane_left(struct nk_context *ctx, int row_h)
{
    float ratio[4] = {0.22f, 0.28f, 0.28f, 0.22f};
    int files = g.ws.tab == TAB_FILES, funcs = g.ws.tab == TAB_FUNCTIONS, marks = g.ws.tab == TAB_BOOKMARKS,
        map = g.ws.tab == TAB_MAP;
    char marks_label[32];
    snprintf(marks_label, sizeof marks_label, g.bm.n ? "Marks (%d)" : "Marks", g.bm.n);
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 4, 4, ratio);
    if (nk_selectable_label(ctx, "Files", NK_TEXT_CENTERED, &files) && files) g.ws.tab = TAB_FILES;
    if (nk_selectable_label(ctx, "Functions", NK_TEXT_CENTERED, &funcs) && funcs) g.ws.tab = TAB_FUNCTIONS;
    if (nk_selectable_label(ctx, marks_label, NK_TEXT_CENTERED, &marks) && marks) g.ws.tab = TAB_BOOKMARKS;
    if (nk_selectable_label(ctx, "Map", NK_TEXT_CENTERED, &map) && map) g.ws.tab = TAB_MAP;
    if (g.ws.tab == TAB_FILES) pane_files(ctx, row_h);
    else if (g.ws.tab == TAB_BOOKMARKS) pane_bookmarks(ctx, row_h);
    else if (g.ws.tab == TAB_MAP) pane_map(ctx, row_h);
    else pane_functions(ctx, row_h);
}

static void pane_bookmarks(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    struct nk_list_view v;
    float sp = ctx->style.window.spacing.y;
    char title[96];
    int i;

    snprintf(title, sizeof title, "%d bookmarks   (Ctrl+D marks the shown function)", g.bm.n);
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    nk_label(ctx, title, NK_TEXT_LEFT);
    nk_layout_row_dynamic(ctx, r.h - 4 * ((float)row_h + sp) - TAB_ROW_H(row_h, sp) - 28, 1);
    if (nk_list_view_begin(ctx, &v, "bmlist", NK_WINDOW_BORDER, row_h, g.bm.n)) {
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < g.bm.n; i++) {
            char label[260];
            int sel = (i == g.bm_sel);
            snprintf(label, sizeof label, "%s  %s%s%s", g.bm.items[i].addr, g.bm.items[i].name, g.bm.items[i].note[0] ? "  - " : "", g.bm.items[i].note);
            if (nk_selectable_label(ctx, label, NK_TEXT_LEFT, &sel) && sel) {
                int fi = find_func_by_addr(g.bm.items[i].addr);
                g.bm_sel = i;
                if (fi >= 0) select_function(fi);
            }
        }
        nk_list_view_end(&v);
    }
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    if (g.bm_sel >= 0 && g.bm_sel < g.bm.n) {
        char note[120];
        snprintf(note, sizeof note, "%s", g.bm.items[g.bm_sel].note);
        nk_label(ctx, "Note:", NK_TEXT_LEFT);
        if (nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, note, sizeof note, nk_filter_default) & NK_EDIT_COMMITED) {
            /* committed with Enter */
        }
        if (strcmp(note, g.bm.items[g.bm_sel].note) != 0) {
            bm_set_note(&g.bm, g.bm_sel, note);
            if (g.bm_file[0]) bm_save(&g.bm, g.bm_file);
        }
        nk_layout_row_dynamic(ctx, (float)row_h + 2, 1);
        if (nk_button_label(ctx, "Remove this bookmark")) {
            bm_remove(&g.bm, g.bm_sel);
            g.bm_sel = -1;
            if (g.bm_file[0]) bm_save(&g.bm, g.bm_file);
        }
    } else {
        nk_label(ctx, "Click a bookmark to open it and add a note.", NK_TEXT_LEFT);
    }
}

static void pane_functions(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    struct nk_list_view v;
    char title[96];
    float sp = ctx->style.window.spacing.y;

    snprintf(title, sizeof title, "%d / %d functions", g.nfiltered, g.nfuncs);
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    nk_label(ctx, title, NK_TEXT_LEFT);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.filter, sizeof g.filter, nk_filter_default);
    {
        static const char *const mode_label[] = {"All", "Named", "Unnamed"};
        int m;
        nk_layout_row_dynamic(ctx, (float)row_h + 2, 3);
        for (m = 0; m < 3; m++) {
            int on = g.fn_mode == m;
            if (nk_selectable_label(ctx, mode_label[m], NK_TEXT_CENTERED, &on) && on) g.fn_mode = m;
        }
    }
    if (strcmp(g.filter, g.filter_applied) != 0 || g.filter_version != g.funcs_version || g.fn_mode != g.fn_mode_applied) rebuild_filter();

    nk_layout_row_dynamic(ctx, r.h - 3 * ((float)row_h + sp) - TAB_ROW_H(row_h, sp) - 28, 1);
    if (nk_list_view_begin(ctx, &v, "fnlist", NK_WINDOW_BORDER, row_h, g.nfiltered)) {
        int i;
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < g.nfiltered; i++) {
            int idx = g.filtered[i], sel = (idx == g.selected);
            char label[140];
            struct nk_rect bounds = nk_widget_bounds(ctx);
            int generated = is_generated_name(g.funcs[idx].name), marked = bm_find(&g.bm, g.funcs[idx].addr) >= 0;
            snprintf(label, sizeof label, "%s%s  %s", marked ? "* " : "", g.funcs[idx].addr, g.funcs[idx].name);
            if (generated) nk_style_push_color(ctx, &ctx->style.selectable.text_normal, nk_rgb(120, 126, 150)); /* made-up names recede */
            else nk_style_push_color(ctx, &ctx->style.selectable.text_normal, nk_rgb(225, 230, 245));
            if (nk_selectable_label(ctx, label, NK_TEXT_LEFT, &sel) && sel) select_function(idx);
            nk_style_pop_color(ctx);
            if (nk_input_mouse_clicked(&ctx->input, NK_BUTTON_RIGHT, bounds)) { /* right-click: open the action menu */
                g.cm_open = g.cm_fresh = 1;
                g.cm_idx = idx;
                g.cm_x = ctx->input.mouse.pos.x;
                g.cm_y = ctx->input.mouse.pos.y;
            }
        }
        nk_list_view_end(&v);
    }
}

static struct nk_color hl_color(HlClass c)
{
    switch (c) {
    case HL_KEYWORD: return nk_rgb(197, 134, 192);
    case HL_TYPE: return nk_rgb(86, 156, 214);
    case HL_NUMBER: return nk_rgb(181, 206, 168);
    case HL_STRING: return nk_rgb(206, 145, 120);
    case HL_COMMENT: return nk_rgb(106, 153, 85);
    case HL_PREPROC: return nk_rgb(155, 155, 155);
    case HL_CALL: return nk_rgb(220, 220, 170);
    default: return nk_rgb(220, 220, 220);
    }
}

/* Lines injected by "Inject overflow annotations" (severity-tagged comments) keep their severity colour. */
static int annotation_color(const char *s, int n, struct nk_color *out)
{
    int i = 0;
    while (i < n && s[i] == ' ') i++;
    if (n - i >= 5 && s[i] == '/' && s[i + 1] == '*' && s[i + 3] == '[') {
        switch (s[i + 4]) {
        case 'C': *out = nk_rgb(255, 95, 95); return 1;
        case 'H': *out = nk_rgb(255, 160, 70); return 1;
        case 'M': *out = nk_rgb(235, 205, 90); return 1;
        case 'L': *out = nk_rgb(130, 205, 130); return 1;
        }
    }
    return 0;
}

static float text_w(const struct nk_user_font *font, const char *s, int n)
{
    return n > 0 ? font->width(font->userdata, font->height, s, n) : 0.0f;
}

static void draw_code_row(struct nk_context *ctx, int r, float gutter_w, const char *needle)
{
    TextView *tv = &g.code;
    const struct nk_user_font *font = ctx->style.font;
    struct nk_command_buffer *canvas;
    struct nk_rect b;
    struct nk_color ac, none = nk_rgba(0, 0, 0, 0);
    const char *s = tv->text + tv->start[r];
    int n = (int)tv->length[r], head = r;
    float tx, ty;
    if (!nk_widget(&b, ctx)) return;
    canvas = nk_window_get_canvas(ctx);
    tx = b.x + gutter_w + 4.0f;
    ty = b.y + (b.h - font->height) * 0.5f;

    if (r == g.bar.goto_row) nk_fill_rect(canvas, b, 0, nk_rgba(90, 90, 40, 110));
    if (needle[0]) {
        int pos = 0, at, m = (int)strlen(needle);
        while ((at = find_in_row(s, n, needle, pos)) >= 0) {
            float x0 = tx + text_w(font, s, at), w = text_w(font, s + at, m);
            nk_fill_rect(canvas, nk_rect(x0, b.y, w, b.h), 0,
                         r == g.bar.cur_row ? nk_rgba(255, 170, 0, 150) : nk_rgba(120, 120, 60, 130));
            pos = at + m;
        }
    }
    if (gutter_w > 0) {
        float pad = text_w(font, " ", 1);
        if (!tv->cont[r]) {
            char num[16];
            int len = snprintf(num, sizeof num, "%d", g.hl_line[r]);
            float w = text_w(font, num, len);
            nk_draw_text(canvas, nk_rect(b.x + gutter_w - w - pad, ty, w + 2, font->height), num, len, font, none,
                         nk_rgb(110, 110, 110));
        }
        nk_stroke_line(canvas, b.x + gutter_w, b.y, b.x + gutter_w, b.y + b.h, 1.0f, nk_rgb(60, 60, 60));
    }

    while (head > 0 && tv->cont[head]) head--;
    if (annotation_color(tv->text + tv->start[head], (int)tv->length[head], &ac)) {
        nk_draw_text(canvas, nk_rect(tx, ty, text_w(font, s, n) + 2, font->height), s, n, font, none, ac);
    } else if (!g.settings.highlight) {
        nk_draw_text(canvas, nk_rect(tx, ty, text_w(font, s, n) + 2, font->height), s, n, font, none,
                     line_color(tv->text + tv->start[head], (int)tv->length[head]));
    } else {
        HlSpan sp[96];
        int block = g.hl_blk[r], ns = hl_row(s, n, &block, sp, 96), k;
        float x = tx;
        for (k = 0; k < ns; k++) {
            float w = text_w(font, s + sp[k].start, sp[k].len);
            nk_draw_text(canvas, nk_rect(x, ty, w + 2, font->height), s + sp[k].start, sp[k].len, font, none,
                         hl_color(sp[k].cls));
            x += w;
        }
    }
}

/* The code pane's text area: line numbers, syntax colours, find highlights, scroll-to-match. */
static void draw_code(struct nk_context *ctx, float height, float width)
{
    static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
    TextView *tv = &g.code;
    const struct nk_user_font *font = ctx->style.font;
    float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) / (float)(sizeof sample - 1);
    int row_h = code_row_height(ctx), digits = 3, cols, i;
    float gutter_w = 0.0f, old_sp = ctx->style.window.spacing.y;
    const char *needle = g.bar.mode == BAR_FIND ? g.bar.text : "";
    struct nk_list_view v;

    if (g.settings.line_numbers) {
        int maxline = g.hl_rows > 0 ? g.hl_line[g.hl_rows - 1] : 0;
        while (maxline >= 1000) {
            digits++;
            maxline /= 10;
        }
        gutter_w = cw * (float)(digits + 2);
    }
    cols = cw > 1.0f ? (int)((width - 30.0f - gutter_w) / cw) : 80;
    tv_layout(tv, cols);

    if (g.hl_version != tv->version || g.hl_cols != tv->built_cols || g.hl_rows != tv->nlines) {
        if (tv->nlines > g.hl_cap) {
            int nc = tv->nlines + 256;
            unsigned char *b = (unsigned char *)realloc(g.hl_blk, (size_t)nc);
            int *l = (int *)realloc(g.hl_line, (size_t)nc * sizeof(int));
            if (b) g.hl_blk = b;
            if (l) g.hl_line = l;
            if (b && l) g.hl_cap = nc;
        }
        if (tv->nlines <= g.hl_cap) {
            hl_row_states(tv->text, tv->start, tv->length, tv->cont, tv->nlines, g.hl_blk, g.hl_line);
            g.hl_rows = tv->nlines;
            g.hl_cols = tv->built_cols;
            g.hl_version = tv->version;
        }
    }
    if (g.hl_rows != tv->nlines) return; /* out of memory: draw nothing rather than read stale rows */

    if (g.bar.seen_version != tv->version || strcmp(g.bar.applied, needle) != 0) {
        int changed = strcmp(g.bar.applied, needle) != 0;
        snprintf(g.bar.applied, sizeof g.bar.applied, "%s", needle);
        g.bar.seen_version = tv->version;
        g.bar.count = find_count(tv, needle);
        if (changed) {
            g.bar.cur_row = find_next_row(tv, needle, g.bar.cur_row >= 0 ? g.bar.cur_row - 1 : -1, 1);
            g.bar.scroll_to = g.bar.cur_row >= 0;
        } else {
            g.bar.cur_row = -1;
        }
    }
    if (g.bar.goto_version != tv->version && g.bar.goto_row >= 0) g.bar.goto_row = -1;

    {
        int target = -1;
        if (g.bar.scroll_to && g.bar.cur_row >= 0) target = g.bar.cur_row;
        if (g.bar.scroll_to_row >= 0) target = g.bar.scroll_to_row;
        if (target >= 0) {
            float y = (float)target * (float)row_h - height / 3.0f;
            nk_group_set_scroll(ctx, "code", 0, (nk_uint)(y > 0 ? y : 0));
        }
        g.bar.scroll_to = 0;
        g.bar.scroll_to_row = -1;
    }

    nk_layout_row_dynamic(ctx, height > 40 ? height : 40, 1);
    ctx->style.window.spacing.y = 0;
    if (nk_list_view_begin(ctx, &v, "code", NK_WINDOW_BORDER, row_h, tv->nlines)) {
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < tv->nlines; i++) draw_code_row(ctx, i, gutter_w, needle);
        nk_list_view_end(&v);
    }
    ctx->style.window.spacing.y = old_sp;
}

static void code_bar(struct nk_context *ctx, int row_h)
{
    nk_flags fl;
    if (g.bar.mode == BAR_FIND) {
        float ratio[6] = {0.10f, 0.42f, 0.10f, 0.10f, 0.18f, 0.10f};
        char info[48];
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 4, 6, ratio);
        nk_label(ctx, "Find", NK_TEXT_LEFT);
        if (g.bar.focus) {
            nk_edit_focus(ctx, NK_EDIT_DEFAULT);
            g.bar.focus = 0;
        }
        fl = nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD | NK_EDIT_SIG_ENTER, g.bar.text, sizeof g.bar.text,
                                            nk_filter_default);
        if (fl & NK_EDIT_COMMITED) {
            find_step(1);
            g.bar.focus = 1; /* keep typing / pressing Enter */
        }
        if (nk_button_label(ctx, "Prev")) find_step(0);
        if (nk_button_label(ctx, "Next")) find_step(1);
        if (!g.bar.text[0]) snprintf(info, sizeof info, " ");
        else if (g.bar.count == 0) snprintf(info, sizeof info, "no match");
        else snprintf(info, sizeof info, "%d match%s", g.bar.count, g.bar.count == 1 ? "" : "es");
        nk_label(ctx, info, NK_TEXT_CENTERED);
        if (nk_button_label(ctx, "x")) g.bar.mode = BAR_NONE;
    } else if (g.bar.mode == BAR_GOTO) {
        float ratio[5] = {0.10f, 0.52f, 0.12f, 0.16f, 0.10f};
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 4, 5, ratio);
        nk_label(ctx, "Go to", NK_TEXT_LEFT);
        if (g.bar.focus) {
            nk_edit_focus(ctx, NK_EDIT_DEFAULT);
            g.bar.focus = 0;
        }
        fl = nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD | NK_EDIT_SIG_ENTER, g.bar.gtext, sizeof g.bar.gtext,
                                            nk_filter_default);
        if (nk_button_label(ctx, "Go") || (fl & NK_EDIT_COMMITED)) {
            do_goto();
            if (g.bar.msg[0]) {
                set_status("%s", g.bar.msg);
                g.bar.focus = 1;
            }
        }
        nk_label(ctx, "line | 0xADDR | name", NK_TEXT_LEFT);
        if (nk_button_label(ctx, "x")) g.bar.mode = BAR_NONE;
    }
}

/* ---- the overview dashboard: shown in the code pane while no function is selected ---- */

static struct nk_color cap_color(const char *cat)
{
    if (!strcmp(cat, "network")) return nk_rgb(34, 211, 238);
    if (!strcmp(cat, "crypto")) return nk_rgb(244, 114, 182);
    if (!strcmp(cat, "registry")) return nk_rgb(251, 191, 36);
    if (!strcmp(cat, "anti-debug")) return nk_rgb(248, 113, 113);
    if (!strcmp(cat, "file")) return nk_rgb(74, 222, 128);
    return nk_rgb(139, 92, 246);
}

static void ov_heading(struct nk_context *ctx, int row_h, const char *text)
{
    nk_layout_row_dynamic(ctx, (float)row_h + 10, 1);
    nk_label_colored(ctx, text, NK_TEXT_LEFT, nk_rgb(150, 190, 235));
}

/* A wrapped paragraph whose row is tall enough for its text at the current width and zoom. */
static void ov_paragraph(struct nk_context *ctx, int row_h, float width, const char *text, struct nk_color col)
{
    float cw = text_w(ctx->style.font, "0123456789", 10) / 10.0f;
    int cols = cw > 1.0f ? (int)((width - 40.0f) / cw) : 60, lines;
    if (cols < 20) cols = 20;
    lines = 1 + (int)(strlen(text) / (size_t)cols);
    nk_layout_row_dynamic(ctx, (float)lines * (float)row_h + 4, 1);
    nk_label_colored_wrap(ctx, text, col);
}

static void draw_overview(struct nk_context *ctx, float height, float width, int row_h)
{
    const cJSON *ov = g.overview, *fn, *imp, *c, *f;
    float rh = (float)row_h;
    nk_layout_row_dynamic(ctx, height > 60 ? height : 60, 1);
    if (!nk_group_begin(ctx, "overview", NK_WINDOW_BORDER)) return;
    if (!ov) {
        nk_layout_row_dynamic(ctx, rh * 2, 1);
        nk_label_wrap(ctx, g.ov_pending ? "Looking over the program (imports, sections, risky calls)..." : "Select a function from the list.");
        nk_group_end(ctx);
        return;
    }
    {
        const cJSON *pg = cJSON_GetObjectItemCaseSensitive(ov, "program");
        char line[300];
        nk_layout_row_dynamic(ctx, rh + 10, 1);
        nk_label_colored(ctx, jstr_of(pg, "name"), NK_TEXT_LEFT, nk_rgb(235, 238, 250));
        snprintf(line, sizeof line, "%s  |  %s  |  %s", jstr_of(pg, "format"), jstr_of(pg, "language"), jstr_of(pg, "compiler"));
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, nk_rgb(138, 144, 168));
    }
    fn = cJSON_GetObjectItemCaseSensitive(ov, "functions");
    if (fn) {
        char line[160];
        nk_size cur = (nk_size)(jnum_of(fn, "named_share") * 1000.0);
        float ratio[2] = {0.62f, 0.38f};
        ov_heading(ctx, row_h, "Naming progress");
        nk_layout_row(ctx, NK_DYNAMIC, rh + 4, 2, ratio);
        nk_progress(ctx, &cur, 1000, NK_FIXED);
        snprintf(line, sizeof line, "%d of %d functions named", (int)jnum_of(fn, "named"), (int)jnum_of(fn, "total"));
        nk_label(ctx, line, NK_TEXT_LEFT);
        nk_layout_row_dynamic(ctx, rh + 6, 2);
        if (nk_button_label(ctx, "Auto-annotate unnamed functions...")) g.ws.action = ACT_ANNOTATE;
        if (nk_button_label(ctx, "Refresh this overview")) overview_request();
    }
    imp = cJSON_GetObjectItemCaseSensitive(ov, "imports");
    if (imp && cJSON_GetObjectItemCaseSensitive(imp, "by_category") && cJSON_GetObjectItemCaseSensitive(imp, "by_category")->child) {
        const cJSON *cats = cJSON_GetObjectItemCaseSensitive(imp, "by_category");
        double top = 1.0;
        int shown = 0;
        char head[120];
        cJSON_ArrayForEach(c, cats) if (c->valuedouble > top) top = c->valuedouble;
        snprintf(head, sizeof head, "What its %d imports say it can do", (int)jnum_of(imp, "total"));
        ov_heading(ctx, row_h, head);
        cJSON_ArrayForEach(c, cats)
        {
            float cr[3] = {0.24f, 0.62f, 0.14f};
            struct nk_rect b;
            char num[16];
            if (shown++ >= 8) break;
            nk_layout_row(ctx, NK_DYNAMIC, rh, 3, cr);
            nk_label(ctx, c->string, NK_TEXT_LEFT);
            if (nk_widget(&b, ctx)) {
                struct nk_command_buffer *cv = nk_window_get_canvas(ctx);
                float w = (b.w - 4) * (float)(c->valuedouble / top);
                nk_fill_rect(cv, nk_rect(b.x, b.y + b.h * 0.25f, b.w, b.h * 0.5f), 3.0f, nk_rgb(32, 36, 56));
                nk_fill_rect(cv, nk_rect(b.x, b.y + b.h * 0.25f, w < 4 ? 4 : w, b.h * 0.5f), 3.0f, cap_color(c->string));
            }
            snprintf(num, sizeof num, "%d", (int)c->valuedouble);
            nk_label(ctx, num, NK_TEXT_RIGHT);
        }
    }
    f = cJSON_GetObjectItemCaseSensitive(ov, "findings");
    if (f && cJSON_GetArraySize(f) > 0) {
        const cJSON *x;
        ov_heading(ctx, row_h, "Findings");
        cJSON_ArrayForEach(x, f)
        {
            char line[500];
            int warn = !strcmp(jstr_of(x, "level"), "warn");
            snprintf(line, sizeof line, "%s %s", warn ? "!" : "-", jstr_of(x, "text"));
            ov_paragraph(ctx, row_h, width, line, warn ? nk_rgb(251, 191, 36) : nk_rgb(190, 196, 215));
        }
    }
    f = cJSON_GetObjectItemCaseSensitive(ov, "next_steps");
    if (f && cJSON_GetArraySize(f) > 0) {
        const cJSON *x;
        ov_heading(ctx, row_h, "Suggested next steps");
        cJSON_ArrayForEach(x, f)
        {
            char line[500];
            snprintf(line, sizeof line, "> %s", x->valuestring ? x->valuestring : "");
            ov_paragraph(ctx, row_h, width, line, nk_rgb(130, 205, 130));
        }
    }
    ov_heading(ctx, row_h, "Quick scans (results appear in the AI pane)");
    nk_layout_row_dynamic(ctx, rh + 6, 3);
    if (nk_button_label(ctx, "Risky calls")) g.ws.action = ACT_SCAN_RISKY;
    if (nk_button_label(ctx, "I/O control codes")) g.ws.action = ACT_SCAN_IOCTL;
    if (nk_button_label(ctx, "Function tables")) g.ws.action = ACT_SCAN_TABLES;
    if (nk_button_label(ctx, "Crypto constants")) g.ws.action = ACT_SCAN_CRYPTO;
    if (nk_button_label(ctx, "Memory map")) g.ws.action = ACT_SCAN_MEMORY;
    if (nk_button_label(ctx, "PE facts")) g.ws.action = ACT_SCAN_PE;
    {
        const cJSON *w = cJSON_GetObjectItemCaseSensitive(ov, "work");
        char line[160];
        snprintf(line, sizeof line, "Saved so far: %d notes, %d edits.", (int)jnum_of(w, "notes"), (int)jnum_of(w, "edits"));
        nk_layout_row_dynamic(ctx, rh + 6, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, nk_rgb(138, 144, 168));
    }
    nk_group_end(ctx);
}
static void fit_line(const char *s, int cols, char *out, size_t n);

static void pane_code(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    float sp = ctx->style.window.spacing.y;
    static const char *const mode_name[] = {"original", "refactored", "annotated"};
    char title[160];
    float ratio[5] = {0.06f, 0.06f, 0.44f, 0.20f, 0.24f};
    float used = (float)row_h + 4 + sp;
    int can_back = g.hist_pos > 0, can_fwd = g.hist_pos + 1 < g.hist_n;

    if (!g.cur_addr[0]) snprintf(title, sizeof title, "Overview");
    else snprintf(title, sizeof title, "%s [%s]%s", g.cur_name, mode_name[g.view], g.decompiling ? " ..." : "");
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 4, 5, ratio);
    if (!can_back) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "<")) g.ws.action = ACT_BACK;
    if (!can_back) nk_widget_disable_end(ctx);
    if (!can_fwd) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, ">")) g.ws.action = ACT_FORWARD;
    if (!can_fwd) nk_widget_disable_end(ctx);
    nk_label(ctx, title, NK_TEXT_LEFT);
    if (nk_button_label(ctx, "Copy") && g.shown_code) copy_to_clipboard(g.shown_code);
    if (g.view == VIEW_ORIGINAL || !g.orig_code) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "Revert") && g.orig_code) show_code(g.orig_code, VIEW_ORIGINAL);
    if (g.view == VIEW_ORIGINAL || !g.orig_code) nk_widget_disable_end(ctx);

    if (g.mv.state == MV_READY && g.mv.code_in_map && g.cur_addr[0]) {   /* what the map says this function does */
        float sratio[2] = {0.80f, 0.20f};
        char line[420], fit[420];
        static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
        const struct nk_user_font *font = ctx->style.font;
        float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) / (float)(sizeof sample - 1);
        int cols = cw > 1.0f ? (int)((r.w * 0.80f - 24) / cw) : 60;
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h, 2, sratio);
        if (g.mv.code_summary[0]) snprintf(line, sizeof line, "Map: %s%s%s", g.mv.code_summary, g.mv.code_stale ? "  (code changed since)" : "",
                                            g.mv.code_unverified ? "  (unverified)" : "");
        else snprintf(line, sizeof line, "Map: no summary yet (Map tab > Summaries...)");
        fit_line(line, cols, fit, sizeof fit);
        nk_label_colored(ctx, fit, NK_TEXT_LEFT, g.mv.code_summary[0] ? th_c(TH_CYAN) : th_c(TH_DIM));
        if (nk_button_label(ctx, "Show in map")) {
            g.ws.tab = TAB_MAP;
            mv_reveal_function(&g.mv, g.cur_addr);
        }
        used += (float)row_h + sp;
    }
    if (g.bar.mode != BAR_NONE) {
        code_bar(ctx, row_h);
        used += (float)row_h + 4 + sp;
    }
    if (g.code_scroll_reset) {
        nk_group_set_scroll(ctx, "code", 0, 0);
        g.code_scroll_reset = 0;
        g.bar.scroll_to = 0;
    }
    if (!g.cur_addr[0] && g.program[0]) draw_overview(ctx, r.h - used - 28, r.w, row_h);
    else draw_code(ctx, r.h - used - 28, r.w);
}

/* ---- settings window ----------------------------------------------------- */

static void sui_row(struct nk_context *ctx, int row_h, const char *label, char *buf, int cap, nk_plugin_filter filter)
{
    float ratio[2] = {0.22f, 0.78f};
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
    nk_label(ctx, label, NK_TEXT_LEFT);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, buf, cap, filter);
}

static void sui_heading(struct nk_context *ctx, int row_h, const char *text)
{
    nk_layout_row_dynamic(ctx, (float)row_h + 6, 1);
    nk_label_colored(ctx, text, NK_TEXT_LEFT, nk_rgb(120, 180, 255));
}

static void sui_probe_line(struct nk_context *ctx, int row_h, const Probe *p, const char *idle)
{
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    if (p->state == PROBE_RUNNING) nk_label(ctx, "Testing ...", NK_TEXT_LEFT);
    else if (p->state == PROBE_DONE) nk_label_colored(ctx, p->message, NK_TEXT_LEFT, p->ok ? nk_rgb(130, 205, 130) : nk_rgb(255, 110, 110));
    else nk_label(ctx, idle, NK_TEXT_LEFT);
}

static void sui_status(struct nk_context *ctx, int row_h, int ok, const char *text)
{
    char line[700];
    snprintf(line, sizeof line, "%s%s", ok ? "Using: " : "", text);
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    nk_label_colored(ctx, line, NK_TEXT_LEFT, ok ? nk_rgb(130, 205, 130) : nk_rgb(255, 110, 110));
}

static void sui_collect_numbers(SettingsUi *u)
{
    u->d.bridge_port = atoi(u->bridge_port);
    u->d.llm.port = atoi(u->llm_port);
    u->d.llm.num_ctx = atoi(u->ctx);
    u->d.llm.max_tokens = atoi(u->maxtok);
    u->d.llm.temperature = atof(u->temp);
}

static void sui_tab_connections(struct nk_context *ctx, int row_h)
{
    SettingsUi *u = &g.sui;
    float ratio[2] = {0.22f, 0.78f};
    int p;
    static const char *const think_name[] = {"Server default", "Off", "On"};

    sui_heading(ctx, row_h, "Ghidra bridge (decompiler)");
    sui_row(ctx, row_h, "Host", u->d.bridge_host, sizeof u->d.bridge_host, nk_filter_default);
    sui_row(ctx, row_h, "Port", u->bridge_port, sizeof u->bridge_port, nk_filter_decimal);
    {
        char key[800];
        snprintf(key, sizeof key, "%s|%s|%s|%s|%s", u->d.ghidra_dir, u->d.python_cmd, u->d.bridge_dir, u->d.llama_server, u->d.model_path);
        if (strcmp(key, u->detect_key) != 0) sui_detect(u);
    }
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    nk_checkbox_label(ctx, "Start the Ghidra bridge automatically with Jix", &u->d.bridge_autostart);
    sui_row(ctx, row_h, "Ghidra", u->d.ghidra_dir, sizeof u->d.ghidra_dir, nk_filter_default);
    sui_status(ctx, row_h, u->ghidra_ok, u->ghidra_ok ? u->ghidra_found : "not found: set the folder that contains ghidraRun.bat");
    sui_row(ctx, row_h, "Python", u->d.python_cmd, sizeof u->d.python_cmd, nk_filter_default);
    sui_status(ctx, row_h, 1, u->python_found);
    sui_row(ctx, row_h, "Bridge", u->d.bridge_dir, sizeof u->d.bridge_dir, nk_filter_default);
    sui_status(ctx, row_h, u->bridge_ok, u->bridge_ok ? u->bridge_found : "not found: bridge\\__main__.py is missing near jix.exe");
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 2);
    if (nk_button_label(ctx, "Test connection")) {
        sui_collect_numbers(u);
        probe_start_bridge(&g.probe_bridge, u->d.bridge_host, u->d.bridge_port);
    }
    nk_label(ctx, "python -m bridge [binary]", NK_TEXT_LEFT);
    sui_probe_line(ctx, row_h, &g.probe_bridge, "Not tested.");

    sui_heading(ctx, row_h, "Model server");
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
    nk_label(ctx, "Provider", NK_TEXT_LEFT);
    if (nk_combo_begin_label(ctx, llm_provider_name(u->d.llm.provider), nk_vec2(300, 4.0f * ((float)row_h + 6)))) {
        nk_layout_row_dynamic(ctx, (float)row_h + 2, 1);
        for (p = 0; p < LLM_PROVIDER_COUNT; p++) {
            if (nk_combo_item_label(ctx, llm_provider_name((LlmProvider)p), NK_TEXT_LEFT)) {
                sui_collect_numbers(u);
                llm_config_set_provider(&u->d.llm, (LlmProvider)p);
                sui_fill_buffers(u);
                probe_cancel(&g.probe_model);
            }
        }
        nk_combo_end(ctx);
    }
    sui_row(ctx, row_h, "Host", u->d.llm.host, sizeof u->d.llm.host, nk_filter_default);
    sui_row(ctx, row_h, "Port", u->llm_port, sizeof u->llm_port, nk_filter_decimal);
    sui_row(ctx, row_h, "Path", u->d.llm.path, sizeof u->d.llm.path, nk_filter_default);
    if (llm_provider_is_openai(u->d.llm.provider)) {
        float kr[3] = {0.22f, 0.54f, 0.24f};
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 3, kr);
        nk_label(ctx, "API key", NK_TEXT_LEFT);
        if (u->show_key) {
            nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, u->d.llm.api_key, sizeof u->d.llm.api_key, nk_filter_default);
        } else {
            char mask[sizeof u->d.llm.api_key];
            size_t n = strlen(u->d.llm.api_key);
            memset(mask, '*', n);
            mask[n] = '\0';
            nk_label(ctx, n ? mask : "(none)", NK_TEXT_LEFT);
        }
        nk_checkbox_label(ctx, "Show / edit", &u->show_key);
    }
    sui_row(ctx, row_h, "Model", u->d.llm.model, sizeof u->d.llm.model, nk_filter_default);
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 2);
    if (nk_button_label(ctx, "Test connection / list models")) {
        sui_collect_numbers(u);
        probe_start_models(&g.probe_model, &u->d.llm);
    }
    nk_label(ctx, u->d.llm.provider == LLM_PROVIDER_BUILTIN ? "Started by Jix (settings below)"
                  : llm_provider_is_openai(u->d.llm.provider) ? "LM Studio: start its local server first" : "ollama serve", NK_TEXT_LEFT);
    sui_probe_line(ctx, row_h, &g.probe_model, "Not tested.");
    if (g.probe_model.state == PROBE_DONE && g.probe_model.ok && g.probe_model.nmodels > 0) {
        int i, rows = g.probe_model.nmodels < 6 ? g.probe_model.nmodels : 6;
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        nk_label(ctx, "Click a model to use it:", NK_TEXT_LEFT);
        nk_layout_row_dynamic(ctx, (float)rows * ((float)row_h + 4) + 8, 1);
        if (nk_group_begin(ctx, "sui_models", NK_WINDOW_BORDER)) {
            nk_layout_row_dynamic(ctx, (float)row_h, 1);
            for (i = 0; i < g.probe_model.nmodels; i++) {
                int sel = strcmp(g.probe_model.models[i], u->d.llm.model) == 0;
                if (nk_selectable_label(ctx, g.probe_model.models[i], NK_TEXT_LEFT, &sel) && sel)
                    snprintf(u->d.llm.model, sizeof u->d.llm.model, "%s", g.probe_model.models[i]);
            }
            nk_group_end(ctx);
        }
    }
    sui_row(ctx, row_h, "Context", u->ctx, sizeof u->ctx, nk_filter_decimal);
    sui_row(ctx, row_h, "Temperature", u->temp, sizeof u->temp, nk_filter_float);
    sui_row(ctx, row_h, "Max reply", u->maxtok, sizeof u->maxtok, nk_filter_decimal); /* tokens; 0 = no limit */
    if (!llm_provider_is_openai(u->d.llm.provider) || u->d.llm.provider == LLM_PROVIDER_BUILTIN) {
        int idx = u->d.llm.think + 1;
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
        nk_label(ctx, "Thinking", NK_TEXT_LEFT);
        if (nk_combo_begin_label(ctx, think_name[idx], nk_vec2(300, 3.0f * ((float)row_h + 6)))) {
            nk_layout_row_dynamic(ctx, (float)row_h + 2, 1);
            for (p = 0; p < 3; p++)
                if (nk_combo_item_label(ctx, think_name[p], NK_TEXT_LEFT)) u->d.llm.think = p - 1;
            nk_combo_end(ctx);
        }
    }
    if (u->d.llm.provider == LLM_PROVIDER_BUILTIN) {
        sui_heading(ctx, row_h, "Built-in model (llama.cpp, started by Jix)");
        nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
        nk_checkbox_label(ctx, "Start the model with Jix and stop it when Jix closes", &u->d.builtin_autostart);
        sui_row(ctx, row_h, "Server", u->d.llama_server, sizeof u->d.llama_server, nk_filter_default);
        sui_status(ctx, row_h, u->server_found[0] != '\0', u->server_found[0] ? u->server_found : "llama-server not found: run Setup Jix.bat, or set its path");
        sui_row(ctx, row_h, "Model file", u->d.model_path, sizeof u->d.model_path, nk_filter_default);
        sui_status(ctx, row_h, u->model_found[0] != '\0', u->model_found[0] ? u->model_found : "no .gguf model found: run Setup Jix.bat, or set its path");
        sui_row(ctx, row_h, "GPU layers", u->gpu, sizeof u->gpu, nk_filter_decimal); /* 99 = all on the GPU, 0 = CPU only */
        sui_row(ctx, row_h, "Parallel requests", u->par, sizeof u->par, nk_filter_decimal);
        sui_row(ctx, row_h, "Extra arguments", u->d.llama_extra, sizeof u->d.llama_extra, nk_filter_default);
        {
            char status[560];
            snprintf(status, sizeof status, "Status: %s%s%s", lp_state_word()[0] ? lp_state_word() : "stopped", g.lp_msg[0] ? " - " : "", g.lp_msg);
            nk_layout_row_dynamic(ctx, (float)row_h, 1);
            nk_label_colored(ctx, status, NK_TEXT_LEFT, g.lp_state == LP_READY ? nk_rgb(130, 205, 130) : g.lp_state == LP_STARTING || g.lp_state == LP_CHECK ? nk_rgb(240, 190, 80) : nk_rgb(255, 110, 110));
        }
        nk_layout_row_dynamic(ctx, (float)row_h + 4, 2);
        if (nk_button_label(ctx, "Apply and restart the model server")) g.ws.action = ACT_SETTINGS_APPLY_LLM;
        if (nk_button_label(ctx, "Show the model server log")) g.ws.action = ACT_LLM_LOG;
    }
    sui_heading(ctx, row_h, "AI agent");
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    nk_checkbox_label(ctx, "Apply safe AI edits at once (comments, naming FUN_ functions); undo in the edit history",
                      &u->d.agent_auto_safe);
    nk_checkbox_label(ctx, "Auto-approve ALL AI edits (renames of named functions and variables too)", &u->d.agent_auto_approve);
    sui_row(ctx, row_h, "Max steps", u->steps, sizeof u->steps, nk_filter_decimal);
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    nk_checkbox_label(ctx, "Summarise long conversations before the context window fills up", &u->d.agent_compact);
    sui_row(ctx, row_h, "Reasoner", u->d.reasoner_model, sizeof u->d.reasoner_model, nk_filter_default);
    nk_layout_row_dynamic(ctx, (float)row_h * 3 + 6, 1);
    nk_label_wrap(ctx, "Reasoner: optional second model (same server) that thinks but cannot use tools; the agent asks it "
                       "when it needs to work out what code does. Leave empty to use one model. Context size above must "
                       "match what the model was loaded with.");
    nk_layout_row_dynamic(ctx, (float)row_h * 2 + 6, 1);
    nk_label_wrap(ctx, "Only loopback addresses are accepted: decompiled code and prompts never leave this machine. "
                       "The API key is stored unencrypted in your settings file.");
}

static void sui_tab_tools(struct nk_context *ctx, int row_h)
{
    SettingsUi *u = &g.sui;
    float ratio[2] = {0.28f, 0.72f};
    int i;
    nk_layout_row_dynamic(ctx, (float)row_h * 4 + 12, 1);
    nk_label_wrap(ctx, "External tools appear in the Tools menu. The command line may use {file} (open program, full path), "
                       "{code} (the shown code, written to a temporary file), {func} and {addr} (selected function). "
                       "Example:  notepad.exe {code}");
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
    nk_label(ctx, "Menu name", NK_TEXT_LEFT);
    nk_label(ctx, "Command line", NK_TEXT_LEFT);
    for (i = 0; i < SETTINGS_TOOLS_MAX; i++) {
        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
        nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, u->d.tools[i].name, sizeof u->d.tools[i].name, nk_filter_default);
        nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, u->d.tools[i].cmd, sizeof u->d.tools[i].cmd, nk_filter_default);
    }
}

static void sui_tab_editor(struct nk_context *ctx, int row_h)
{
    SettingsUi *u = &g.sui;
    char label[48];
    float ratio[2] = {0.30f, 0.70f};
    snprintf(label, sizeof label, "Zoom: %d%%", u->d.zoom_pct);
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 4, 2, ratio);
    nk_label(ctx, label, NK_TEXT_LEFT);
    nk_slider_int(ctx, ZOOM_MIN, &u->d.zoom_pct, ZOOM_MAX, 5);
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    nk_checkbox_label(ctx, "Show line numbers in the code view", &u->d.line_numbers);
    nk_checkbox_label(ctx, "Syntax highlighting", &u->d.highlight);
    nk_layout_row_dynamic(ctx, (float)row_h * 3, 1);
    nk_label_wrap(ctx, "Shortcuts: Ctrl+= / Ctrl+- / Ctrl+0 or Ctrl+mouse wheel change the zoom. Help > Keyboard Shortcuts lists the rest.");
}

static void draw_settings(struct nk_context *ctx, int w, int h, int row_h)
{
    SettingsUi *u = &g.sui;
    float ww = w < 800 ? (float)w - 20 : 780, wh = h < 720 ? (float)h - 20 : 700;
    struct nk_rect bounds = nk_rect(((float)w - ww) / 2, ((float)h - wh) / 2, ww, wh);
    if (!u->open) return;
    if (nk_begin_titled(ctx, "settings", "Settings", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE |
                            NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx);
        float sp = ctx->style.window.spacing.y;
        float body_h = r.h - 2 * ((float)row_h + 6 + sp) - ((float)row_h + 4 + sp) - 24;
        int t0 = u->tab == SUI_TAB_CONN, t1 = u->tab == SUI_TAB_TOOLS, t2 = u->tab == SUI_TAB_EDITOR;

        nk_layout_row_dynamic(ctx, (float)row_h + 6, 3);
        if (nk_selectable_label(ctx, "Connections", NK_TEXT_CENTERED, &t0) && t0) u->tab = SUI_TAB_CONN;
        if (nk_selectable_label(ctx, "Tools", NK_TEXT_CENTERED, &t1) && t1) u->tab = SUI_TAB_TOOLS;
        if (nk_selectable_label(ctx, "Editor", NK_TEXT_CENTERED, &t2) && t2) u->tab = SUI_TAB_EDITOR;

        nk_layout_row_dynamic(ctx, body_h > 100 ? body_h : 100, 1);
        if (nk_group_begin(ctx, "sui_body", NK_WINDOW_BORDER)) {
            if (u->tab == SUI_TAB_CONN) sui_tab_connections(ctx, row_h);
            else if (u->tab == SUI_TAB_TOOLS) sui_tab_tools(ctx, row_h);
            else sui_tab_editor(ctx, row_h);
            nk_group_end(ctx);
        }

        nk_layout_row_dynamic(ctx, (float)row_h + 6, 1);
        if (u->err[0]) nk_label_colored(ctx, u->err, NK_TEXT_LEFT, nk_rgb(255, 110, 110));
        else nk_label_colored(ctx, u->note, NK_TEXT_LEFT, nk_rgb(130, 205, 130));

        nk_layout_row_dynamic(ctx, (float)row_h + 4, 3);
        if (nk_button_label(ctx, "Save & Close")) sui_apply(1);
        if (nk_button_label(ctx, "Apply")) sui_apply(0);
        if (nk_button_label(ctx, "Cancel")) u->open = 0;
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "settings") || nk_window_is_hidden(ctx, "settings")) u->open = 0;
}

static void pane_llm(struct nk_context *ctx, int row_h)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    float sp = ctx->style.window.spacing.y;
    float model_ratio[2] = {0.2f, 0.8f}, prompt_ratio[2] = {0.78f, 0.22f}, opt_ratio[3] = {0.34f, 0.42f, 0.24f};
    int agent_busy = g.agent && agent_state(g.agent) != AG_IDLE;
    int agent_on = g.settings.agent_mode;
    int busy = llm_busy(g.llm) || agent_busy;
    int can_run = g.orig_code != NULL && !busy && !g.decompiling;
    int can_agent = g.ws.program[0] && strcmp(g.ws.state, "ready") == 0 && !busy;
    int can_send = agent_on ? can_agent : can_run;
    int refactor_ok = g.has_refactor && strcmp(g.refactor_addr, g.cur_addr) == 0;
    int overflow_ok = g.has_overflow && g.overflow.n > 0 && strcmp(g.overflow_addr, g.cur_addr) == 0;
    float rows_h = 6 * ((float)row_h + sp) + 14 + sp; /* fixed rows below/above the log */
    int before_mode, before_auto;
    nk_flags fl;

    int show_cont = agent_on && can_agent && g.agent && agent_can_continue(g.agent);

    if (g.ag_awaiting) rows_h += 3.0f * (float)row_h + (float)row_h + 4 + 2 * sp;
    if (show_cont) rows_h += (float)row_h + 4 + sp;

    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h, 2, model_ratio);
    nk_label(ctx, "Model", NK_TEXT_LEFT);
    if (busy) nk_widget_disable_begin(ctx);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.model, sizeof g.model, nk_filter_default);
    if (busy) nk_widget_disable_end(ctx);

    nk_layout_row_dynamic(ctx, (float)row_h + 4, 3);
    if (!can_run) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "Refactor")) start_run(mcp_tool_find(TOOL_REFACTOR));
    if (nk_button_label(ctx, "Overflows")) start_run(mcp_tool_find(TOOL_OVERFLOW));
    if (!can_run) nk_widget_disable_end(ctx);
    if (!busy) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "Cancel")) {
        if (agent_busy) {
            agent_cancel(g.agent);
        } else {
            llm_cancel(g.llm);
            g.run_active = 0;
            chat_printf("\n(cancelled)\n\n");
            set_status("LLM: cancelled.");
        }
    }
    if (!busy) nk_widget_disable_end(ctx);

    /* agent controls */
    before_mode = g.settings.agent_mode;
    before_auto = g.settings.agent_auto_approve;
    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 3, opt_ratio);
    nk_checkbox_label(ctx, g.settings.agent_mode ? "Agent mode: ON" : "Agent mode: off", &g.settings.agent_mode);
    nk_checkbox_label(ctx, g.settings.agent_auto_approve ? "Auto-approve: ON" : "Auto-approve: off",
                      &g.settings.agent_auto_approve);
    if (!g.agent || agent_busy) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "New chat") && g.agent) {
        agent_reset(g.agent);
        chat_printf("(agent conversation cleared)\n\n");
    }
    if (!g.agent || agent_busy) nk_widget_disable_end(ctx);
    if (g.settings.agent_mode != before_mode) {
        settings_save(&g.settings, g.settings_file);
        if (g.settings.agent_mode)
            chat_printf("(agent mode: the AI can search functions, read code, callers, strings and disassembly by itself, and "
                        "propose renames and comments that you approve. The model must support tool calling, e.g. Qwen 2.5/3, "
                        "Llama 3.1+, Mistral.)\n\n");
    }
    if (g.settings.agent_auto_approve != before_auto) {
        agent_set_options(g.agent, g.settings.agent_auto_approve, g.settings.agent_max_steps);
        settings_save(&g.settings, g.settings_file);
    }

    if (show_cont) { /* a run stopped at the step limit (or failed): carry on from where it was */
        nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
        if (nk_button_label(ctx, "Continue the last run")) {
            agent_set_options(g.agent, g.settings.agent_auto_approve, g.settings.agent_max_steps);
            if (agent_continue(g.agent) == 0) set_status("Agent: working...");
            else set_status("Agent: could not continue (%s).", llm_last_error(g.llm)[0] ? llm_last_error(g.llm) : "busy");
        }
    }

    draw_lines(ctx, &g.chat, "chat", r.h - rows_h - 28, r.w, &g.chat_seen_version);

    if (g.ag_awaiting) { /* the AI proposes an edit: show exactly what it is and ask */
        char text[480];
        snprintf(text, sizeof text, "The AI wants to %s.", g.ag_summary);
        nk_layout_row_dynamic(ctx, 3.0f * (float)row_h, 1);
        nk_label_wrap(ctx, text);
        nk_layout_row_dynamic(ctx, (float)row_h + 4, 3);
        if (nk_button_label(ctx, "Approve")) g.ag_answer = 1;
        if (nk_button_label(ctx, "Deny")) g.ag_answer = 2;
        if (nk_button_label(ctx, "Allow all")) g.ag_answer = 3;
    }

    nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, prompt_ratio);
    fl = nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD | NK_EDIT_SIG_ENTER, g.prompt, sizeof g.prompt,
                                        nk_filter_default);
    if (!can_send) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, agent_on ? "Send" : "Ask") || (fl & NK_EDIT_COMMITED)) {
        if (agent_on) ag_start_message();
        else start_run(NULL);
    }
    if (!can_send) nk_widget_disable_end(ctx);

    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    if (!refactor_ok) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "Inject refactored code")) show_code(g.refactor.code, VIEW_REFACTORED);
    if (!refactor_ok) nk_widget_disable_end(ctx);
    nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
    if (!overflow_ok || !g.orig_code) nk_widget_disable_begin(ctx);
    if (nk_button_label(ctx, "Inject overflow annotations")) {
        char *annotated = analysis_annotate_code(g.orig_code, &g.overflow);
        if (annotated) {
            show_code(annotated, VIEW_ANNOTATED);
            free(annotated);
        }
    }
    if (!overflow_ok || !g.orig_code) nk_widget_disable_end(ctx);
}

/* A floating window with what the models reasoned (reasoning_content / <think> text), live. */
static void draw_think(struct nk_context *ctx, int w, int h, int row_h)
{
    float ww = w < 720 ? (float)w - 40 : 580, wh = h < 640 ? (float)h - 90 : 480;
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 16, 80, ww, wh); /* over the code view, clear of the chat pane */
    if (!g.think_open) return;
    if (nk_begin_titled(ctx, "think", "AI thinking", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE |
                            NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx);
        float sp = ctx->style.window.spacing.y;
        int active = g.agent && agent_state(g.agent) != AG_IDLE;
        float ratio[2] = {0.25f, 0.75f};

        nk_layout_row(ctx, NK_DYNAMIC, (float)row_h + 2, 2, ratio);
        if (nk_button_label(ctx, "Clear")) {
            tv_clear(&g.think);
            g.think_started = 0;
        }
        nk_label(ctx, active ? "The model is working..." : "Idle.", NK_TEXT_LEFT);
        if (!g.think.len) {
            nk_layout_row_dynamic(ctx, (float)row_h * 5, 1);
            nk_label_wrap(ctx, "Nothing yet. Reasoning models (Qwen3, DeepSeek-R1 distills, gpt-oss) stream their thoughts "
                               "here while the agent works; so does the second 'reasoner' model if one is set in Settings. "
                               "Models that do not reason leave this empty.");
        } else {
            draw_lines(ctx, &g.think, "think_log", r.h - ((float)row_h + 2 + sp) - 12, r.w, &g.think_seen_version);
        }
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "think") || nk_window_is_hidden(ctx, "think")) g.think_open = 0;
}

/* "text" cut to about `cols` characters, on one line. */
static void fit_line(const char *s, int cols, char *out, size_t n)
{
    size_t i = 0;
    if (cols < 8) cols = 8;
    for (; s[i] && i + 1 < n && i < (size_t)cols; i++) out[i] = (unsigned char)s[i] < 32 ? ' ' : s[i];
    if (s[i] && i >= 3) out[i - 1] = out[i - 2] = out[i - 3] = '.';
    out[i] = '\0';
}

static const char *edit_kind_label(const char *kind)
{
    if (!strcmp(kind, "rename_function")) return "rename";
    if (!strcmp(kind, "rename_variable")) return "variable";
    if (!strcmp(kind, "set_comment")) return "comment";
    if (!strcmp(kind, "set_signature")) return "signature";
    if (!strcmp(kind, "retype_variable")) return "retype";
    if (!strcmp(kind, "create_struct")) return "structure";
    return kind;
}

/* What the AI (and you) learned and changed: saved notes, and the edit history with Undo. */
static void draw_notes(struct nk_context *ctx, int w, int h, int row_h)
{
    float ww = w < 780 ? (float)w - 40 : 660, wh = h < 660 ? (float)h - 90 : 540;
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 50, 110, ww, wh);
    if (!g.nw_open) return;
    if (strcmp(g.nw_filter, g.nw_filter_seen) != 0) {
        snprintf(g.nw_filter_seen, sizeof g.nw_filter_seen, "%s", g.nw_filter);
        g.nw_stale = 1;
    }
    if (g.nw_stale && nb_now_ms() >= g.nw_next_ms) {
        g.nw_next_ms = nb_now_ms() + 300u;
        nw_request();
    }
    if (nk_begin_titled(ctx, "notes", "Notes and edit history", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE |
                            NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx);
        float sp = ctx->style.window.spacing.y, rh = (float)row_h;
        float list_h = r.h - (rh + 6 + sp) - (rh + 2 + sp) - 3 * rh - (rh + 4 + sp) - (rh + sp) - 4 * sp - 16;
        static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
        const struct nk_user_font *font = ctx->style.font;
        float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) / (float)(sizeof sample - 1);
        int cols = cw > 1.0f ? (int)((r.w * 0.74f) / cw) : 60, nn = 0, nj = 0;
        float ratio[3] = {0.76f, 0.12f, 0.12f}, frat[2] = {0.14f, 0.86f};
        const cJSON *rows, *e;
        int t0, t1;
        char head[48];

        if (g.nw_notes) nn = (int)jnum_of(g.nw_notes, "total");
        if (g.nw_journal) nj = (int)jnum_of(g.nw_journal, "total");
        t0 = g.nw_tab == 0;
        t1 = g.nw_tab == 1;
        nk_layout_row_dynamic(ctx, rh + 6, 2);
        snprintf(head, sizeof head, "Notes (%d)", nn);
        if (nk_selectable_label(ctx, head, NK_TEXT_CENTERED, &t0) && t0) g.nw_tab = 0;
        snprintf(head, sizeof head, "Edit history (%d)", nj);
        if (nk_selectable_label(ctx, head, NK_TEXT_CENTERED, &t1) && t1) g.nw_tab = 1;

        nk_layout_row(ctx, NK_DYNAMIC, rh + 2, 2, frat);
        if (g.nw_tab == 0) {
            nk_label(ctx, "Filter", NK_TEXT_LEFT);
            nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.nw_filter, sizeof g.nw_filter, nk_filter_default);
        } else {
            nk_label(ctx, "", NK_TEXT_LEFT);
            nk_label(ctx, "Newest first. Undo puts back what an edit replaced (refused if it was changed again).", NK_TEXT_LEFT);
        }

        nk_layout_row_dynamic(ctx, list_h > 80 ? list_h : 80, 1);
        if (nk_group_begin(ctx, "nw_list", NK_WINDOW_BORDER)) {
            if (g.nw_tab == 0) {
                rows = g.nw_notes ? cJSON_GetObjectItemCaseSensitive(g.nw_notes, "notes") : NULL;
                if (!nn) {
                    nk_layout_row_dynamic(ctx, rh * 3, 1);
                    nk_label_wrap(ctx, "No notes yet. Ask the AI to explain a function (right-click it in the list); it saves a "
                                       "one-line summary here, and they are kept with the program between sessions.");
                }
                cJSON_ArrayForEach(e, rows)
                {
                    char line[400], full[700], fit[400];
                    const cJSON *at = cJSON_GetObjectItemCaseSensitive(e, "address");
                    int has_addr = cJSON_IsString(at) && at->valuestring, sel = 0;
                    if (has_addr) snprintf(full, sizeof full, "%s %s: %s", at->valuestring, jstr_of(e, "name"), jstr_of(e, "text"));
                    else snprintf(full, sizeof full, "note: %s", jstr_of(e, "text"));
                    fit_line(full, cols, fit, sizeof fit);
                    snprintf(line, sizeof line, "%s", fit);
                    nk_layout_row(ctx, NK_DYNAMIC, rh + 2, 3, ratio);
                    if (nk_selectable_label(ctx, line, NK_TEXT_LEFT, &sel) && sel) snprintf(g.nw_detail, sizeof g.nw_detail, "%s", full);
                    if (!has_addr || find_func_by_addr(at->valuestring) < 0) nk_widget_disable_begin(ctx);
                    if (nk_button_label(ctx, "Go") && has_addr) {
                        int fi = find_func_by_addr(at->valuestring);
                        if (fi >= 0) select_function(fi);
                    }
                    if (!has_addr || find_func_by_addr(at->valuestring) < 0) nk_widget_disable_end(ctx);
                    if (nk_button_label(ctx, "Delete")) {
                        cJSON *p = cJSON_CreateObject();
                        cJSON_AddStringToObject(p, "id", jstr_of(e, "id"));
                        bridge_request(&g.bridge, BR_REQ_NOTE_DEL, "note_delete", p, "");
                    }
                }
            } else {
                rows = g.nw_journal ? cJSON_GetObjectItemCaseSensitive(g.nw_journal, "entries") : NULL;
                if (!nj) {
                    nk_layout_row_dynamic(ctx, rh * 3, 1);
                    nk_label_wrap(ctx, "No edits yet. Renames and comments made by the AI (or by you through Jix) are listed "
                                       "here so you can undo them.");
                }
                cJSON_ArrayForEach(e, rows)
                {
                    char full[700], fit[400];
                    int undone = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(e, "undone")), sel = 0;
                    const cJSON *oldv = cJSON_GetObjectItemCaseSensitive(e, "old");
                    snprintf(full, sizeof full, "#%d %s [%s] %s %s: %s -> %s%s", (int)jnum_of(e, "id"), jstr_of(e, "time") + 11,
                             jstr_of(e, "source"), edit_kind_label(jstr_of(e, "kind")), jstr_of(e, "address"),
                             cJSON_IsString(oldv) ? oldv->valuestring : "(nothing)", jstr_of(e, "new"), undone ? "  (undone)" : "");
                    fit_line(full, cols, fit, sizeof fit);
                    nk_layout_row(ctx, NK_DYNAMIC, rh + 2, 3, ratio);
                    if (nk_selectable_label(ctx, fit, NK_TEXT_LEFT, &sel) && sel) snprintf(g.nw_detail, sizeof g.nw_detail, "%s", full);
                    if (undone) nk_widget_disable_begin(ctx);
                    if (nk_button_label(ctx, "Undo")) request_undo((int)jnum_of(e, "id"));
                    if (undone) nk_widget_disable_end(ctx);
                    if (nk_button_label(ctx, "Go")) {
                        int fi = find_func_by_addr(jstr_of(e, "address"));
                        if (fi >= 0) select_function(fi);
                    }
                }
            }
            nk_group_end(ctx);
        }

        nk_layout_row_dynamic(ctx, 3 * rh, 1);
        nk_label_wrap(ctx, g.nw_detail[0] ? g.nw_detail : "Click a row to read all of it.");
        nk_layout_row_dynamic(ctx, rh + 4, 2);
        if (nk_button_label(ctx, "Export report (Markdown)...")) g.ws.action = ACT_EXPORT_REPORT;
        if (nk_button_label(ctx, "Undo the last edit")) g.ws.action = ACT_UNDO_LAST;
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label(ctx, g.nw_msg, NK_TEXT_LEFT);
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "notes") || nk_window_is_hidden(ctx, "notes")) g.nw_open = 0;
}

static void draw_annotate(struct nk_context *ctx, int w, int h, int row_h)
{
    float ww = w < 780 ? (float)w - 40 : 640, wh = h < 640 ? (float)h - 90 : 520;
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 70, 100, ww, wh);
    if (!g.ann_open) return;
    if (nk_begin_titled(ctx, "annotate", "Auto-annotate (callees first)", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE |
                            NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx);
        float rh = (float)row_h, sp = ctx->style.window.spacing.y;
        float ratio[2] = {0.55f, 0.45f};
        int running = annotate_is_running(&g.ann_st);
        int can_start = !running && !g.ann_started;
        nk_size cur = (nk_size)(annotate_fraction(&g.ann_st) * 1000.0f);
        char line[400], prog[96];
        const cJSON *e;

        nk_layout_row_dynamic(ctx, rh * 3, 1);
        nk_label_wrap(ctx, "Names and summarises the functions that still have generated names, starting with the ones that call nothing "
                           "else, so each prompt can say what the functions below it do. Uses the model chosen in Settings. Every "
                           "change is journaled and can be undone.");
        snprintf(line, sizeof line, "Model: %s (%s)", g.settings.llm.model[0] ? g.settings.llm.model : "none chosen",
                 llm_provider_name(g.settings.llm.provider));
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label(ctx, line, NK_TEXT_LEFT);

        if (!can_start) nk_widget_disable_begin(ctx);
        nk_layout_row(ctx, NK_DYNAMIC, rh + 2, 2, ratio);
        nk_label(ctx, "How many functions (0 = all)", NK_TEXT_LEFT);
        nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.ann_max, sizeof g.ann_max, nk_filter_decimal);
        nk_label(ctx, "Skip functions smaller than (bytes)", NK_TEXT_LEFT);
        nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, g.ann_min, sizeof g.ann_min, nk_filter_decimal);
        nk_label(ctx, "Names to improve", NK_TEXT_LEFT);
        if (nk_combo_begin_label(ctx, annotate_name_mode_label(g.ann_opt.name_mode), nk_vec2(320, 4.0f * ((float)rh + 6)))) {
            int m;
            nk_layout_row_dynamic(ctx, (float)rh + 2, 1);
            for (m = 0; m < ANN_NAME_MODES; m++)
                if (nk_combo_item_label(ctx, annotate_name_mode_label(m), NK_TEXT_LEFT)) g.ann_opt.name_mode = m;
            nk_combo_end(ctx);
        }
        nk_layout_row_dynamic(ctx, rh + 2, 3);
        nk_checkbox_label(ctx, "Dry run (propose only)", &g.ann_opt.dry_run);
        nk_checkbox_label(ctx, "Write comments", &g.ann_opt.comments);
        nk_checkbox_label(ctx, "Resume earlier run", &g.ann_opt.resume);
        if (!can_start) nk_widget_disable_end(ctx);

        nk_layout_row_dynamic(ctx, rh + 6, 2);
        if (!can_start) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, g.ann_opt.dry_run ? "Start (dry run)" : "Start")) ann_start();
        if (!can_start) nk_widget_disable_end(ctx);
        if (can_start) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, "Stop")) ann_stop();
        if (can_start) nk_widget_disable_end(ctx);

        annotate_progress_text(&g.ann_st, prog, sizeof prog);
        nk_layout_row_dynamic(ctx, rh + 2, 1);
        nk_progress(ctx, &cur, 1000, NK_FIXED);
        snprintf(line, sizeof line, "%s   renamed %d, proposed %d, abstained %d, failed %d, skipped %d   (%.0f s)", prog, g.ann_st.renamed,
                 g.ann_st.proposed, g.ann_st.abstained, g.ann_st.failed, g.ann_st.skipped, g.ann_st.elapsed_s);
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label(ctx, line, NK_TEXT_LEFT);

        {
            /* what the rows above use, so the list of results gets the rest of the window */
            float used = 3 * rh + rh + 2 * (rh + 2) + (rh + 2) + (rh + 6) + (rh + 2) + rh + 2 * rh + 12 * sp;
            nk_layout_row_dynamic(ctx, r.h - used > 80 ? r.h - used : 80, 1);
        }
        if (nk_group_begin(ctx, "ann_recent", NK_WINDOW_BORDER)) {
            nk_layout_row_dynamic(ctx, rh, 1);
            if (!g.ann_recent || cJSON_GetArraySize(g.ann_recent) == 0) {
                nk_label(ctx, "Latest results appear here.", NK_TEXT_LEFT);
            } else {
                cJSON_ArrayForEach(e, g.ann_recent)
                {
                    char entry[420];
                    annotate_format_entry(e, entry, sizeof entry);
                    nk_label(ctx, entry, NK_TEXT_LEFT);
                }
            }
            nk_group_end(ctx);
        }
        nk_layout_row_dynamic(ctx, 2 * rh, 1);
        nk_label_wrap(ctx, g.ann_msg);
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "annotate") || nk_window_is_hidden(ctx, "annotate")) g.ann_open = 0;
}

/* ---- command palette (Ctrl+K): every action and every function by typing a few letters ---- */

typedef struct {
    const char *label;
    Action act;
    int needs_program, needs_function;
} PalItem;

static const PalItem PAL_ITEMS[] = {
    {"Auto-annotate unnamed functions (AI)", ACT_ANNOTATE, 1, 0},
    {"Overview: what is this file? (PE facts)", ACT_SCAN_PE, 1, 0},
    {"Memory map and packing check", ACT_SCAN_MEMORY, 1, 0},
    {"Scan for risky calls (strcpy, sprintf ...)", ACT_SCAN_RISKY, 1, 0},
    {"Scan for crypto constants and tables", ACT_SCAN_CRYPTO, 1, 0},
    {"Find I/O control codes (drivers)", ACT_SCAN_IOCTL, 1, 0},
    {"Find function-pointer tables (vtables, dispatch)", ACT_SCAN_TABLES, 1, 0},
    {"Imports: what the program calls", ACT_SCAN_IMPORTS, 1, 0},
    {"Strings", ACT_SCAN_STRINGS, 1, 0},
    {"Call tree of the selected function", ACT_SCAN_CALLTREE, 1, 1},
    {"Library functions the selected function can reach", ACT_SCAN_REACH, 1, 1},
    {"Hex dump of the selected function", ACT_SCAN_HEX, 1, 1},
    {"Call graph window", ACT_CALLGRAPH, 1, 1},
    {"Bookmark / remove bookmark (Ctrl+D)", ACT_BOOKMARK, 1, 1},
    {"Show bookmarks", ACT_BOOKMARK_TAB, 0, 0},
    {"Show the code map", ACT_MAP_TAB, 1, 0},
    {"Code map: write summaries (AI)...", ACT_MAP_SUMMARIES, 1, 0},
    {"Code map: export map.html and open it", ACT_MAP_EXPORT, 1, 0},
    {"Open folder...", ACT_OPEN_FOLDER, 0, 0},
    {"Open file...", ACT_OPEN_FILE, 0, 0},
    {"Find in code (Ctrl+F)", ACT_FIND, 0, 0},
    {"Go to line, address or function (Ctrl+G)", ACT_GOTO, 0, 0},
    {"Notes and edit history", ACT_NOTES, 0, 0},
    {"Agent activity: watch what Hermes does through Jix", ACT_AGENTLOG, 0, 0},
    {"Undo the last edit", ACT_UNDO_LAST, 1, 0},
    {"Export report (Markdown)", ACT_EXPORT_REPORT, 1, 0},
    {"AI thinking window", ACT_THINKING, 0, 0},
    {"Restart the model server", ACT_LLM_RESTART, 0, 0},
    {"Show the model server log", ACT_LLM_LOG, 0, 0},
    {"Restart the Ghidra bridge", ACT_RESTART_BRIDGE, 0, 0},
    {"Show the Ghidra bridge log", ACT_BRIDGE_LOG, 0, 0},
    {"Settings (Ctrl+,)", ACT_SETTINGS, 0, 0},
    {"Zoom in", ACT_ZOOM_IN, 0, 0},
    {"Zoom out", ACT_ZOOM_OUT, 0, 0},
    {"Reset zoom", ACT_ZOOM_RESET, 0, 0},
    {"Keyboard shortcuts", ACT_SHORTCUTS, 0, 0},
};
#define PAL_N ((int)(sizeof PAL_ITEMS / sizeof PAL_ITEMS[0]))
#define PAL_FUNCS 8
#define PAL_ROWS 12

static void pal_open_now(void)
{
    g.pal_open = 1;
    g.pal_focus = 1;
    g.pal_q[0] = '\0';
    g.pal_sel = 0;
}

static void draw_palette(struct nk_context *ctx, int w, int h, int row_h)
{
    const char *labels[PAL_N + PAL_FUNCS];
    int kinds[PAL_N + PAL_FUNCS]; /* >= 0: index into PAL_ITEMS; -1 - k: function index k */
    static char fl[PAL_FUNCS][160];
    int n = 0, i, ranks[PAL_ROWS], nr, nf = 0, run = -1;
    int has_prog = g.program[0] != '\0', has_fn = g.cur_addr[0] != '\0';
    float pw = w < 700 ? (float)w - 40 : 620, rh = (float)row_h, ph = (float)(PAL_ROWS + 2) * (rh + 7) + 16;
    struct nk_rect rect = nk_rect(((float)w - pw) / 2, 80, pw, ph > (float)h - 100 ? (float)h - 100 : ph);
    nk_flags fl_edit;
    if (!g.pal_open) return;
    if (nk_input_is_mouse_pressed(&ctx->input, NK_BUTTON_LEFT) && !nk_input_is_mouse_hovering_rect(&ctx->input, rect) && !g.pal_focus) {
        g.pal_open = 0; /* a click elsewhere closes it */
        return;
    }
    for (i = 0; i < PAL_N; i++) {
        if ((PAL_ITEMS[i].needs_program && !has_prog) || (PAL_ITEMS[i].needs_function && !has_fn)) continue;
        labels[n] = PAL_ITEMS[i].label;
        kinds[n++] = i;
    }
    if (strlen(g.pal_q) >= 2) { /* matching functions are offered too */
        for (i = 0; i < g.nfuncs && nf < PAL_FUNCS; i++)
            if (icontains(g.funcs[i].name, g.pal_q) || icontains(g.funcs[i].addr, g.pal_q)) {
                snprintf(fl[nf], sizeof fl[nf], "Go to %s  %s", g.funcs[i].name, g.funcs[i].addr);
                labels[n] = fl[nf];
                kinds[n++] = -1 - i;
                nf++;
            }
    }
    nr = pal_rank(labels, n, g.pal_q, ranks, PAL_ROWS);
    if (g.pal_move) {
        g.pal_sel += g.pal_move;
        g.pal_move = 0;
    }
    if (nr == 0) g.pal_sel = 0;
    else if (g.pal_sel < 0) g.pal_sel = nr - 1;
    else if (g.pal_sel >= nr) g.pal_sel = 0;

    if (nk_begin(ctx, "palette", rect, NK_WINDOW_BORDER | NK_WINDOW_NO_SCROLLBAR)) {
        nk_layout_row_dynamic(ctx, rh + 6, 1);
        if (g.pal_focus) {
            nk_edit_focus(ctx, NK_EDIT_DEFAULT);
            g.pal_focus = 0;
        }
        {
            char before[sizeof g.pal_q];
            snprintf(before, sizeof before, "%s", g.pal_q);
            fl_edit = nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD | NK_EDIT_SIG_ENTER, g.pal_q, sizeof g.pal_q, nk_filter_default);
            if (strcmp(before, g.pal_q) != 0) g.pal_sel = 0; /* typing restarts the selection at the best match */
        }
        if ((fl_edit & NK_EDIT_COMMITED) && nr > 0) run = g.pal_sel;
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, nr ? "Up / Down to choose, Enter to run, Esc to close" : "Nothing matches.", NK_TEXT_LEFT, nk_rgb(138, 144, 168));
        for (i = 0; i < nr; i++) {
            int sel = i == g.pal_sel;
            nk_layout_row_dynamic(ctx, rh + 4, 1);
            if (nk_selectable_label(ctx, labels[ranks[i]], NK_TEXT_LEFT, &sel) && sel) run = i;
        }
    }
    nk_end(ctx);
    if (run >= 0 && run < nr) {
        int k = kinds[ranks[run]];
        g.pal_open = 0;
        if (k >= 0) g.ws.action = PAL_ITEMS[k].act;
        else select_function(-1 - k);
    }
}

/* ---- call graph window: the selected function with who calls it and what it calls; click a box to go there ---- */

static void cg_request(void)
{
    static const char *const dir[2] = {"callers", "callees"};
    int d;
    if (!g.cur_addr[0] || !bridge_is_connected(&g.bridge)) return;
    cJSON_Delete(g.cg_callers);
    cJSON_Delete(g.cg_callees);
    g.cg_callers = g.cg_callees = NULL;
    snprintf(g.cg_for, sizeof g.cg_for, "%s", g.cur_addr);
    g.cg_inflight = 2;
    for (d = 0; d < 2; d++) {
        char tag[64];
        cJSON *p = cJSON_CreateObject();
        cJSON_AddStringToObject(p, "function", g.cur_addr);
        cJSON_AddStringToObject(p, "direction", dir[d]);
        cJSON_AddNumberToObject(p, "limit", 14);
        snprintf(tag, sizeof tag, "%s:%s", dir[d], g.cur_addr);
        if (bridge_request(&g.bridge, BR_REQ_GRAPH, "function_refs", p, tag) < 0) g.cg_inflight--;
    }
}

static void cg_node(struct nk_context *ctx, struct nk_command_buffer *cv, struct nk_rect box, const char *name, const char *addr, int center,
                    int clickable)
{
    const struct nk_user_font *f = ctx->style.font;
    char text[96];
    int hover = clickable && nk_input_is_mouse_hovering_rect(&ctx->input, box), maxc = (int)((box.w - 14.0f) / (f->height * 0.55f));
    int generated = is_generated_name(name);
    AnimRgb edge = center ? TH_CYAN : hover ? TH_VIOLET : TH_BORDER;
    nk_fill_rect(cv, box, 5.0f, center ? nk_rgb(32, 52, 76) : hover ? nk_rgb(44, 48, 78) : nk_rgb(28, 32, 50));
    nk_stroke_rect(cv, box, 5.0f, center ? 2.0f : 1.0f, th_c(edge));
    if (maxc < 6) maxc = 6;
    snprintf(text, sizeof text, "%s", name);
    if ((int)strlen(text) > maxc) snprintf(text + maxc - 2, sizeof text - (size_t)maxc + 2, "..");
    th_text(cv, f, box.x + 7.0f, box.y + 4.0f, box.w - 10.0f, text, generated ? TH_DIM : TH_TEXT);
    th_text(cv, f, box.x + 7.0f, box.y + 4.0f + f->height + 1.0f, box.w - 10.0f, addr, TH_DIM);
}

static void draw_callgraph(struct nk_context *ctx, int w, int h, int row_h)
{
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 90, 120, w < 900 ? (float)w - 40 : 760, h < 700 ? (float)h - 130 : 560);
    if (!g.cg_open) return;
    if (g.cur_addr[0] && strcmp(g.cur_addr, g.cg_for) != 0 && g.cg_inflight <= 0) cg_request();
    if (nk_begin_titled(ctx, "callgraph", "Call graph", bounds, NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE |
                                                                   NK_WINDOW_CLOSABLE | NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx), b;
        float rh = (float)row_h;
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, g.cur_addr[0] ? "Callers on the left, callees on the right. Click a box to go there." : "Select a function first.", NK_TEXT_LEFT,
                         nk_rgb(138, 144, 168));
        nk_layout_row_dynamic(ctx, r.h - rh - 24 > 80 ? r.h - rh - 24 : 80, 1);
        if (g.cur_addr[0] && nk_widget(&b, ctx)) {
            struct nk_command_buffer *cv = nk_window_get_canvas(ctx);
            float bw = b.w < 520 ? b.w * 0.30f : 190.0f, bh = rh * 2.0f + 10.0f, gap = 8.0f;
            struct nk_rect mid = nk_rect(b.x + (b.w - bw) / 2, b.y + (b.h - bh) / 2, bw, bh);
            int side, goto_idx = -1;
            for (side = 0; side < 2; side++) {
                const cJSON *arr = cJSON_GetObjectItemCaseSensitive(side ? g.cg_callees : g.cg_callers, "functions"), *e;
                int cnt = cJSON_GetArraySize(arr), k = 0, fit = (int)((b.h - 8.0f) / (bh + gap));
                float x = side ? b.x + b.w - bw - 6.0f : b.x + 6.0f, y0;
                if (fit < 1) fit = 1;
                if (cnt > fit) cnt = fit;
                y0 = b.y + (b.h - (float)cnt * (bh + gap) + gap) / 2.0f;
                cJSON_ArrayForEach(e, arr)
                {
                    struct nk_rect box;
                    struct nk_vec2 a, z;
                    if (k >= cnt) break;
                    box = nk_rect(x, y0 + (float)k * (bh + gap), bw, bh);
                    a = side ? nk_vec2(mid.x + mid.w, mid.y + mid.h / 2) : nk_vec2(box.x + box.w, box.y + box.h / 2);
                    z = side ? nk_vec2(box.x, box.y + box.h / 2) : nk_vec2(mid.x, mid.y + mid.h / 2);
                    nk_stroke_curve(cv, a.x, a.y, a.x + (z.x - a.x) * 0.5f, a.y, a.x + (z.x - a.x) * 0.5f, z.y, z.x, z.y, 1.4f, nk_rgb(70, 78, 120));
                    cg_node(ctx, cv, box, jstr_of(e, "name"), jstr_of(e, "address"), 0, 1);
                    if (nk_input_mouse_clicked(&ctx->input, NK_BUTTON_LEFT, box)) goto_idx = find_func_by_addr(jstr_of(e, "address"));
                    k++;
                }
                if (!cnt) {
                    char none[40];
                    snprintf(none, sizeof none, "%s", g.cg_inflight > 0 ? "loading..." : side ? "calls nothing known" : "no known callers");
                    th_text(cv, ctx->style.font, x + 6, b.y + b.h / 2 - rh / 2, bw, none, TH_DIM);
                }
            }
            cg_node(ctx, cv, mid, g.cur_name, g.cur_addr, 1, 0);
            if (goto_idx >= 0) select_function(goto_idx);
        }
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "callgraph") || nk_window_is_hidden(ctx, "callgraph")) g.cg_open = 0;
}

/* The right-click menu of the function list: a small floating window (popups do not work inside scrolling lists). */
static void draw_ctxmenu(struct nk_context *ctx, int w, int h, int row_h)
{
    float mw = 300, mh = 9.0f * ((float)row_h + 9) + 6, x = g.cm_x, y = g.cm_y;
    struct nk_rect rect;
    int ai_ok = g.agent && agent_state(g.agent) == AG_IDLE && !llm_busy(g.llm) && g.ws.program[0] && strcmp(g.ws.state, "ready") == 0;
    if (!g.cm_open) return;
    if (g.cm_idx < 0 || g.cm_idx >= g.nfuncs) {
        g.cm_open = 0;
        return;
    }
    if (x + mw > (float)w) x = (float)w - mw;
    if (y + mh > (float)h) y = (float)h - mh;
    rect = nk_rect(x, y, mw, mh);
    if (g.cm_fresh) g.cm_fresh = 0;
    else if (nk_input_is_mouse_pressed(&ctx->input, NK_BUTTON_LEFT) && !nk_input_is_mouse_hovering_rect(&ctx->input, rect)) {
        g.cm_open = 0; /* a click elsewhere closes it */
        return;
    }
    if (nk_begin(ctx, "ctxmenu", rect, NK_WINDOW_BORDER | NK_WINDOW_NO_SCROLLBAR)) {
        struct { const char *label; int act, needs_ai; } items[] = {
            {"Open", CTX_OPEN, 0},
            {"Explain with the AI", CTX_EXPLAIN, 1},
            {"Suggest a name (AI)", CTX_NAME, 1},
            {"Who calls this", CTX_CALLERS, 0},
            {"What does it call", CTX_CALLEES, 0},
            {"Copy address", CTX_COPY, 0},
            {"Bookmark / remove bookmark", CTX_BOOKMARK, 0},
        };
        size_t i;
        nk_layout_row_dynamic(ctx, (float)row_h + 2, 1);
        nk_label_colored(ctx, g.funcs[g.cm_idx].name, NK_TEXT_LEFT, nk_rgb(150, 190, 235));
        for (i = 0; i < sizeof items / sizeof items[0]; i++) {
            int off = items[i].needs_ai && !ai_ok;
            nk_layout_row_dynamic(ctx, (float)row_h + 4, 1);
            if (off) nk_widget_disable_begin(ctx);
            if (nk_button_label(ctx, items[i].label)) {
                g.ctx_act = items[i].act;
                g.ctx_idx = g.cm_idx;
                g.cm_open = 0;
            }
            if (off) nk_widget_disable_end(ctx);
        }
    }
    nk_end(ctx);
}

static float menu_w(const struct nk_context *ctx, const char *label)
{
    return text_w(ctx->style.font, label, (int)strlen(label)) + 26.0f; /* follows the zoom level */
}

static void menu_item(struct nk_context *ctx, const char *label, int enabled, Action act)
{
    if (!enabled) nk_widget_disable_begin(ctx);
    if (nk_menu_item_label(ctx, label, NK_TEXT_LEFT)) g.ws.action = act;
    if (!enabled) nk_widget_disable_end(ctx);
}

static void menu_bar(struct nk_context *ctx, int row_h)
{
    int connected = bridge_is_connected(&g.bridge);
    int has_root = g.ws.root[0] != '\0';
    int has_program = g.ws.program[0] != '\0' && strcmp(g.ws.state, "loading") != 0;
    int has_code = g.shown_code != NULL && g.orig_code != NULL;
    int i, any_tool = 0;
    float rh = (float)row_h;

    nk_menubar_begin(ctx);
    nk_layout_row_begin(ctx, NK_STATIC, rh, 6);

    nk_layout_row_push(ctx, menu_w(ctx, "File"));
    if (nk_menu_begin_label(ctx, "File", NK_TEXT_LEFT, nk_vec2(420, (15.0f + (g.ws.recent.n ? g.ws.recent.n + 1 : 0)) * (rh + 6) + 40))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        menu_item(ctx, "Open Folder...    Ctrl+O", connected, ACT_OPEN_FOLDER);
        menu_item(ctx, "Open File...", connected, ACT_OPEN_FILE);
        menu_item(ctx, "Refresh Files    F5", has_root, ACT_REFRESH);
        menu_item(ctx, "Close Program", has_program, ACT_CLOSE_PROGRAM);
        menu_item(ctx, "Save Code As...    Ctrl+S", has_code, ACT_SAVE_CODE);
        menu_item(ctx, "Save Analysis Log...", g.chat.len > 0, ACT_SAVE_LOG);
        menu_item(ctx, "Export Report (Markdown)...", has_program, ACT_EXPORT_REPORT);
        menu_item(ctx, "Settings...    Ctrl+,", 1, ACT_SETTINGS);
        menu_item(ctx, "Restart Ghidra Bridge", 1, ACT_RESTART_BRIDGE);
        menu_item(ctx, "Show Bridge Log", 1, ACT_BRIDGE_LOG);
        menu_item(ctx, "Restart Model Server", g.settings.llm.provider == LLM_PROVIDER_BUILTIN, ACT_LLM_RESTART);
        menu_item(ctx, "Show Model Server Log", g.settings.llm.provider == LLM_PROVIDER_BUILTIN, ACT_LLM_LOG);
        if (g.ws.recent.n) {
            nk_label(ctx, "Recent folders", NK_TEXT_LEFT);
            for (i = 0; i < g.ws.recent.n; i++) {
                char label[96], item[120];
                shorten_left(g.ws.recent.paths[i], label, sizeof label, 52);
                snprintf(item, sizeof item, "%d  %s", i + 1, label);
                if (!connected) nk_widget_disable_begin(ctx);
                if (nk_menu_item_label(ctx, item, NK_TEXT_LEFT)) ws_open_folder(g.ws.recent.paths[i]);
                if (!connected) nk_widget_disable_end(ctx);
            }
        }
        if (nk_menu_item_label(ctx, "Exit", NK_TEXT_LEFT)) PostMessageW(g_wnd, WM_CLOSE, 0, 0);
        nk_menu_end(ctx);
    }

    nk_layout_row_push(ctx, menu_w(ctx, "Edit"));
    if (nk_menu_begin_label(ctx, "Edit", NK_TEXT_LEFT, nk_vec2(380, 8.0f * (rh + 6) + 20))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        if (!has_code) nk_widget_disable_begin(ctx);
        if (nk_menu_item_label(ctx, "Copy Code", NK_TEXT_LEFT) && g.shown_code) copy_to_clipboard(g.shown_code);
        if (!has_code) nk_widget_disable_end(ctx);
        menu_item(ctx, "Find...    Ctrl+F", 1, ACT_FIND);
        menu_item(ctx, "Find Next    F3", g.bar.text[0] != '\0', ACT_FIND_NEXT);
        menu_item(ctx, "Find Previous    Shift+F3", g.bar.text[0] != '\0', ACT_FIND_PREV);
        menu_item(ctx, "Go To...    Ctrl+G", 1, ACT_GOTO);
        menu_item(ctx, "Back    Alt+Left", g.hist_pos > 0, ACT_BACK);
        menu_item(ctx, "Forward    Alt+Right", g.hist_pos + 1 < g.hist_n, ACT_FORWARD);
        menu_item(ctx, "Undo Last Edit (AI or yours)", has_program, ACT_UNDO_LAST);
        nk_menu_end(ctx);
    }

    nk_layout_row_push(ctx, menu_w(ctx, "View"));
    if (nk_menu_begin_label(ctx, "View", NK_TEXT_LEFT, nk_vec2(400, 16.0f * (rh + 6) + 20))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        if (nk_menu_item_label(ctx, "Files tab", NK_TEXT_LEFT)) g.ws.tab = TAB_FILES;
        if (nk_menu_item_label(ctx, "Functions tab", NK_TEXT_LEFT)) g.ws.tab = TAB_FUNCTIONS;
        menu_item(ctx, "Bookmarks tab", 1, ACT_BOOKMARK_TAB);
        if (nk_menu_item_label(ctx, "Map tab", NK_TEXT_LEFT)) g.ws.tab = TAB_MAP;
        if (nk_menu_item_label(ctx, g.ws.show_all ? "[x] Show all file types" : "[ ] Show all file types",
                               NK_TEXT_LEFT)) {
            g.ws.show_all = !g.ws.show_all;
            if (g.ws.root[0]) ws_request_list();
        }
        if (nk_menu_item_label(ctx, g.settings.line_numbers ? "[x] Line numbers" : "[ ] Line numbers", NK_TEXT_LEFT)) {
            g.settings.line_numbers = !g.settings.line_numbers;
            settings_save(&g.settings, g.settings_file);
        }
        if (nk_menu_item_label(ctx, g.settings.highlight ? "[x] Syntax highlighting" : "[ ] Syntax highlighting",
                               NK_TEXT_LEFT)) {
            g.settings.highlight = !g.settings.highlight;
            settings_save(&g.settings, g.settings_file);
        }
        if (nk_menu_item_label(ctx, g.settings.animations ? "[x] Animations" : "[ ] Animations", NK_TEXT_LEFT)) {
            g.settings.animations = !g.settings.animations;
            settings_save(&g.settings, g.settings_file);
        }
        menu_item(ctx, g.think_open ? "[x] AI thinking window" : "[ ] AI thinking window", 1, ACT_THINKING);
        menu_item(ctx, g.nw_open ? "[x] Notes and edit history" : "[ ] Notes and edit history", 1, ACT_NOTES);
        menu_item(ctx, g.act_open ? "[x] Agent activity (what Hermes is doing)" : "[ ] Agent activity (what Hermes is doing)", 1, ACT_AGENTLOG);
        menu_item(ctx, g.cg_open ? "[x] Call graph window" : "[ ] Call graph window", g.cur_addr[0] != 0, ACT_CALLGRAPH);
        menu_item(ctx, "Command palette    Ctrl+K", 1, ACT_PALETTE);
        menu_item(ctx, "Zoom In    Ctrl+=", 1, ACT_ZOOM_IN);
        menu_item(ctx, "Zoom Out    Ctrl+-", 1, ACT_ZOOM_OUT);
        menu_item(ctx, "Reset Zoom    Ctrl+0", 1, ACT_ZOOM_RESET);
        nk_menu_end(ctx);
    }

    nk_layout_row_push(ctx, menu_w(ctx, "Analyze"));
    if (nk_menu_begin_label(ctx, "Analyze", NK_TEXT_LEFT, nk_vec2(540, 21.0f * (rh + 6) + 20))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        menu_item(ctx, g.ann_open ? "[x] Auto-annotate unnamed functions (AI)..." : "[ ] Auto-annotate unnamed functions (AI)...", has_program, ACT_ANNOTATE);
        nk_label(ctx, "Code map", NK_TEXT_LEFT);
        if (!has_program) nk_widget_disable_begin(ctx);
        if (nk_menu_item_label(ctx, "Code map: show the Map tab", NK_TEXT_LEFT) && has_program) g.ws.tab = TAB_MAP;
        if (nk_menu_item_label(ctx, "Code map: write summaries...", NK_TEXT_LEFT) && has_program) {
            g.ws.tab = TAB_MAP;
            g.mv_sum_open = 1;
        }
        if (nk_menu_item_label(ctx, "Code map: export map.html and open it", NK_TEXT_LEFT) && has_program) {
            g.ws.tab = TAB_MAP;
            mv_export(&g.mv);
        }
        if (!has_program) nk_widget_disable_end(ctx);
        nk_label(ctx, "Whole program", NK_TEXT_LEFT);
        menu_item(ctx, "What is this file? (PE facts)", has_program, ACT_SCAN_PE);
        menu_item(ctx, "Memory map and packing check", has_program, ACT_SCAN_MEMORY);
        menu_item(ctx, "Scan for risky calls (strcpy, sprintf ...)", has_program, ACT_SCAN_RISKY);
        menu_item(ctx, "Scan for crypto constants and tables", has_program, ACT_SCAN_CRYPTO);
        menu_item(ctx, "Find I/O control codes (drivers)", has_program, ACT_SCAN_IOCTL);
        menu_item(ctx, "Find function-pointer tables (vtables, dispatch)", has_program, ACT_SCAN_TABLES);
        menu_item(ctx, "Imports (what the program calls)", has_program, ACT_SCAN_IMPORTS);
        menu_item(ctx, "Strings", has_program, ACT_SCAN_STRINGS);
        nk_label(ctx, "Selected function", NK_TEXT_LEFT);
        menu_item(ctx, "Call tree (what it calls)", has_program && g.cur_addr[0], ACT_SCAN_CALLTREE);
        menu_item(ctx, "Library functions it can reach", has_program && g.cur_addr[0], ACT_SCAN_REACH);
        menu_item(ctx, "Hex dump of its first 256 bytes", has_program && g.cur_addr[0], ACT_SCAN_HEX);
        nk_label(ctx, "Results appear in the AI pane.", NK_TEXT_LEFT);
        nk_menu_end(ctx);
    }

    nk_layout_row_push(ctx, menu_w(ctx, "Tools"));
    if (nk_menu_begin_label(ctx, "Tools", NK_TEXT_LEFT, nk_vec2(380, (SETTINGS_TOOLS_MAX + 3.0f) * (rh + 6) + 20))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        menu_item(ctx, "AI agent tools (list)", g.agent != NULL, ACT_AI_TOOLS);
        for (i = 0; i < SETTINGS_TOOLS_MAX; i++) {
            const ExtTool *t = &g.settings.tools[i];
            if (!t->cmd[0]) continue;
            any_tool = 1;
            if (nk_menu_item_label(ctx, t->name[0] ? t->name : t->cmd, NK_TEXT_LEFT)) {
                g.ws.action = ACT_RUN_TOOL;
                g.ws.action_arg = i;
            }
        }
        if (!any_tool) nk_label(ctx, "No external tools configured.", NK_TEXT_LEFT);
        menu_item(ctx, "Configure tools...", 1, ACT_SETTINGS);
        nk_menu_end(ctx);
    }

    nk_layout_row_push(ctx, menu_w(ctx, "Help"));
    if (nk_menu_begin_label(ctx, "Help", NK_TEXT_LEFT, nk_vec2(300, 2.0f * (rh + 6) + 20))) {
        nk_layout_row_dynamic(ctx, rh, 1);
        menu_item(ctx, "Keyboard Shortcuts", 1, ACT_SHORTCUTS);
        nk_menu_end(ctx);
    }
    nk_layout_row_end(ctx);
    nk_menubar_end(ctx);
}

static unsigned long g_ui_t0; /* when the window first drew: the animations run on the time since then */

/* What the banner and the status bar show: connection, the model, and whether the AI is working right now. */
static ThemeState theme_state(void)
{
    ThemeState s;
    int working = llm_busy(g.llm) || (g.rllm && llm_busy(g.rllm)) ||
                  (g.agent && agent_state(g.agent) != AG_IDLE && agent_state(g.agent) != AG_APPROVAL);
    s.bridge = bridge_is_connected(&g.bridge) ? 2 : bp_running(&g.bp) ? 1 : 0;
    s.busy = working;
    s.animate = g.settings.animations;
    s.provider = llm_provider_name(g.settings.llm.provider);
    s.model = g.model;
    s.model_state = g.settings.llm.provider != LLM_PROVIDER_BUILTIN ? 0
                    : g.lp_state == LP_READY ? 2 : (g.lp_state == LP_FAILED || g.lp_state == LP_MISSING) ? 3 : g.lp_state != LP_OFF ? 1 : 0;
    return s;
}

static void draw_ui(struct nk_context *ctx, int w, int h, int row_h)
{
    char status[400];
    if (nk_begin(ctx, "root", nk_rect(0, 0, (float)w, (float)h), NK_WINDOW_NO_SCROLLBAR | NK_WINDOW_BACKGROUND)) {
        struct nk_rect r = nk_window_get_content_region(ctx), bounds;
        float banner_h = (float)row_h * 2.0f + 6.0f;
        float gh = r.h - (float)row_h - 22.0f - ((float)row_h + 12.0f) - banner_h - 8.0f; /* status row, menu bar, banner */
        unsigned long now = (unsigned long)(nb_now_ms() - g_ui_t0);
        ThemeState ts = theme_state();

        menu_bar(ctx, row_h);
        nk_layout_row_dynamic(ctx, banner_h, 1);
        if (nk_widget(&bounds, ctx)) theme_banner(ctx, bounds, now, &ts);
        nk_layout_row_begin(ctx, NK_DYNAMIC, gh, 3);
        nk_layout_row_push(ctx, g.ws.tab == TAB_MAP ? 0.34f : 0.22f);
        if (nk_group_begin_titled(ctx, "g_funcs", "Workspace", NK_WINDOW_BORDER | NK_WINDOW_TITLE)) {
            pane_left(ctx, row_h);
            nk_group_end(ctx);
        }
        nk_layout_row_push(ctx, g.ws.tab == TAB_MAP ? 0.36f : 0.44f);
        if (nk_group_begin_titled(ctx, "g_code", "Decompiled pseudocode", NK_WINDOW_BORDER | NK_WINDOW_TITLE)) {
            pane_code(ctx, row_h);
            nk_group_end(ctx);
        }
        nk_layout_row_push(ctx, g.ws.tab == TAB_MAP ? 0.30f : 0.34f);
        if (nk_group_begin_titled(ctx, "g_llm", "Local LLM analysis", NK_WINDOW_BORDER | NK_WINDOW_TITLE)) {
            pane_llm(ctx, row_h);
            nk_group_end(ctx);
        }
        nk_layout_row_end(ctx);

        snprintf(status, sizeof status, "Ghidra: %s | %s: %s | %s", bridge_is_connected(&g.bridge) ? "connected" : bp_running(&g.bp) ? "starting..." : "offline",
                 llm_provider_name(g.settings.llm.provider), g.model, g.status);
        nk_layout_row_dynamic(ctx, (float)row_h + 4.0f, 1);
        if (nk_widget(&bounds, ctx)) {
            {
                const cJSON *fo = g.overview ? cJSON_GetObjectItemCaseSensitive(g.overview, "functions") : NULL;
                if (fo) snprintf(status, sizeof status, "%d/%d named | ", (int)jnum_of(fo, "named"), (int)jnum_of(fo, "total"));
                else status[0] = '\0';
            }
            snprintf(status + strlen(status), sizeof status - strlen(status), "%s%s%s%s: %s | %s", llm_provider_name(g.settings.llm.provider), lp_state_word()[0] ? " (" : "", lp_state_word(),
                     lp_state_word()[0] ? ")" : "", g.model, g.status);
            theme_statusbar(ctx, bounds, now, &ts, status);
        }
        if (ts.animate) theme_fade_in(ctx, nk_rect(0, 0, (float)w, (float)h), now);
    }
    nk_end(ctx);
}

/* ---- window / entry ----------------------------------------------------- */

static LRESULT CALLBACK wnd_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    /* A bare Alt press (or Alt+F10) would start the window menu's modal loop, which stops this program's own loop: no
     * redraws, no streaming text, no bridge polling until the next key. Alt+Space (the system menu) still works. */
    if (msg == WM_SYSCOMMAND && (wp & 0xFFF0) == SC_KEYMENU && lp == 0) return 0;
    if (msg == WM_KEYDOWN && g.pal_open && (wp == VK_UP || wp == VK_DOWN)) { /* the palette is driven by the arrow keys (the GDI backend has none); holding repeats */
        g.pal_move += wp == VK_DOWN ? 1 : -1;
        return 0;
    }
    if ((msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && !(lp & (1 << 30))) { /* shortcuts; ignore auto-repeat */
        int ctrl = GetKeyState(VK_CONTROL) < 0, shift = GetKeyState(VK_SHIFT) < 0, alt = (lp & (1 << 29)) != 0;
        Action a = ACT_NONE;
        if (ctrl && !alt) {
            switch (wp) {
            case 'O': a = bridge_is_connected(&g.bridge) ? ACT_OPEN_FOLDER : ACT_NONE; break;
            case 'S': a = ACT_SAVE_CODE; break;
            case 'F': a = ACT_FIND; break;
            case 'G': a = ACT_GOTO; break;
            case 'D': a = ACT_BOOKMARK; break;
            case 'K': a = ACT_PALETTE; break;
            case '0':
            case VK_NUMPAD0: a = ACT_ZOOM_RESET; break;
            case VK_OEM_PLUS:
            case VK_ADD: a = ACT_ZOOM_IN; break;
            case VK_OEM_MINUS:
            case VK_SUBTRACT: a = ACT_ZOOM_OUT; break;
            case VK_OEM_COMMA: a = ACT_SETTINGS; break;
            default: break;
            }
        } else if (alt && wp == VK_LEFT) {
            a = ACT_BACK;
        } else if (alt && wp == VK_RIGHT) {
            a = ACT_FORWARD;
        } else if (wp == VK_F5) {
            a = ACT_REFRESH;
        } else if (wp == VK_F3) {
            a = shift ? ACT_FIND_PREV : ACT_FIND_NEXT;
        } else if (wp == VK_ESCAPE && (g.pal_open || g.sui.open || g.bar.mode != BAR_NONE)) {
            a = ACT_ESCAPE;
        }
        if (a != ACT_NONE) {
            g.ws.action = a;
            return 0;
        }
    }
    if (msg == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(wp) & MK_CONTROL)) { /* Ctrl+wheel zooms */
        g.ws.action = GET_WHEEL_DELTA_WPARAM(wp) > 0 ? ACT_ZOOM_IN : ACT_ZOOM_OUT;
        return 0;
    }
    if (nk_gdi_handle_event(wnd, msg, wp, lp)) return 0;
    return DefWindowProcW(wnd, msg, wp, lp);
}

static void usage(void)
{
    MessageBoxA(NULL,
                "jix [options]   (options override the saved settings for this run)\n"
                "  --bridge-host H --bridge-port P   Ghidra bridge (default 127.0.0.1:9876)\n"
                "  --provider ollama|lmstudio|custom model server type (default ollama)\n"
                "  --llm-host H --llm-port P         model server (defaults: Ollama 11434, LM Studio 1234)\n"
                "  --model NAME                      model id\n"
                "  --ctx N                           context tokens (default 8192)\n"
                "  --think 0|1                       send Ollama 'think' flag (default: unset)\n"
                "  --trace FILE                      append MCP tools/call JSON-RPC lines to FILE\n"
                "  --workspace DIR                   open this folder on connect (default: last used)\n"
                "Settings can also be changed in File > Settings. Only loopback hosts are accepted.",
                "Jix", MB_OK);
}

/* Last resort: record where Jix crashed (the bridge dies with it via its job object). */
static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
    char path[MAX_PATH + 32];
    void *frames[24];
    unsigned char *base = (unsigned char *)GetModuleHandleA(NULL);
    FILE *f;
    snprintf(path, sizeof path, "%s\\crash.log", g.data_dir);
    f = fopen(path, "a");
    if (f) {
        int n = (int)CaptureStackBackTrace(0, 24, frames, NULL), i;
        fprintf(f, "jix crashed: exception 0x%08lx at %p (module base %p, offset 0x%lx)\n",
                (unsigned long)ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress, (void *)base,
                (unsigned long)((unsigned char *)ep->ExceptionRecord->ExceptionAddress - base));
        for (i = 0; i < n; i++) fprintf(f, "  #%d %p (+0x%lx)\n", i, frames[i], (unsigned long)((unsigned char *)frames[i] - base));
        fclose(f);
    }
    {
        char msg[MAX_PATH + 120];
        snprintf(msg, sizeof msg, "Jix crashed (exception 0x%08lx). Details were written to:\n%s",
                 (unsigned long)ep->ExceptionRecord->ExceptionCode, path);
        MessageBoxA(NULL, msg, "Jix", MB_OK | MB_ICONERROR);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    int i, running = 1, redraw = 2, open_settings = 0;
    WNDCLASSW wc;
    RECT rc = {0, 0, 1500, 900};
    DWORD style = WS_OVERLAPPEDWINDOW, exstyle = WS_EX_APPWINDOW;
    HDC dc;
    HDC screen;
    struct nk_context *ctx;
    Settings *st = &g.settings;
    char verr[240];
    int argc = __argc;
    char **argv = __argv;
    (void)prev;
    (void)cmd;
    (void)show;

    /* saved settings first, then command-line options on top */
    {
        const char *appdata = getenv("APPDATA");
        if (appdata && *appdata) {
            char dir[MAX_PATH];
            snprintf(dir, sizeof dir, "%s\\Jix", appdata);
            CreateDirectoryA(dir, NULL);
            snprintf(g.data_dir, sizeof g.data_dir, "%s", dir);
            snprintf(g.ws.recent_file, sizeof g.ws.recent_file, "%s\\recent.txt", dir);
            snprintf(g.settings_file, sizeof g.settings_file, "%s\\settings.json", dir);
        } else {
            snprintf(g.data_dir, sizeof g.data_dir, ".");
            snprintf(g.ws.recent_file, sizeof g.ws.recent_file, "jix_recent.txt");
            snprintf(g.settings_file, sizeof g.settings_file, "jix_settings.json");
        }
        recent_load(&g.ws.recent, g.ws.recent_file);
    }
    {
        char exe[MAX_PATH], *slash;
        GetModuleFileNameA(NULL, exe, sizeof exe);
        slash = strrchr(exe, '\\');
        if (slash) *slash = '\0';
        snprintf(g.exe_dir, sizeof g.exe_dir, "%s", exe);
    }
    SetUnhandledExceptionFilter(crash_filter);
    ann_init();
    al_init(&g.act);
    bm_init(&g.bm);
    g.bm_sel = -1;
    if (settings_load(st, g.settings_file) < 0) {
        set_status("Could not read %s; using defaults.", g.settings_file);
    }
    for (i = 1; i < argc; i++) {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--bridge-host") && v) snprintf(st->bridge_host, sizeof st->bridge_host, "%s", argv[++i]);
        else if (!strcmp(a, "--bridge-port") && v) st->bridge_port = atoi(argv[++i]);
        else if (!strcmp(a, "--provider") && v) {
            LlmProvider p = !strcmp(v, "lmstudio") ? LLM_PROVIDER_LMSTUDIO
                            : !strcmp(v, "custom") ? LLM_PROVIDER_CUSTOM : LLM_PROVIDER_OLLAMA;
            llm_config_set_provider(&st->llm, p);
            i++;
        }
        else if (!strcmp(a, "--llm-host") && v) snprintf(st->llm.host, sizeof st->llm.host, "%s", argv[++i]);
        else if (!strcmp(a, "--llm-port") && v) st->llm.port = atoi(argv[++i]);
        else if (!strcmp(a, "--model") && v) snprintf(st->llm.model, sizeof st->llm.model, "%s", argv[++i]);
        else if (!strcmp(a, "--ctx") && v) st->llm.num_ctx = atoi(argv[++i]);
        else if (!strcmp(a, "--think") && v) st->llm.think = atoi(argv[++i]) ? 1 : 0;
        else if (!strcmp(a, "--trace") && v) g.trace = fopen(argv[++i], "ab");
        else if (!strcmp(a, "--workspace") && v) snprintf(g.ws.start_folder, sizeof g.ws.start_folder, "%s", argv[++i]);
        else {
            usage();
            return 2;
        }
    }
    if (st->llm.num_ctx < 1024) st->llm.num_ctx = 1024;
    if (settings_validate(st, verr, sizeof verr) < 0) { /* e.g. a hand-edited non-loopback host */
        set_status("Settings problem: %s", verr);
        open_settings = 1;
    }

    if (nb_net_init() != 0) {
        MessageBoxA(NULL, "Winsock initialisation failed.", "Jix", MB_ICONERROR);
        return 1;
    }
    OleInitialize(NULL); /* the folder picker's modern dialog style needs COM */
    g.start_ms = nb_now_ms();
    bridge_init(&g.bridge, st->bridge_host, st->bridge_port);
    mv_init(&g.mv);
    mv_attach_bridge(&g.mv, &g.bridge);
    g.llm = llm_create(&st->llm);
    {
        AgentHost ah;
        memset(&ah, 0, sizeof ah);
        ah.log = ag_log;
        ah.thinking = ag_thinking_cb;
        ah.exec = ag_exec;
        ah.approve = ag_approve_cb;
        ah.changed = ag_changed_cb;
        ah.finished = ag_finished_cb;
        g.agent = agent_create(g.llm, &ah);
        agent_set_options(g.agent, st->agent_auto_approve, st->agent_max_steps);
        agent_set_auto_safe(g.agent, st->agent_auto_safe);
        agent_set_compaction(g.agent, st->agent_compact);
        g.rllm = llm_create(&st->llm);
        reasoner_sync();
    }
    g.history = cJSON_CreateArray();
    g.selected = -1;
    g.hist_pos = -1;
    g.bar.cur_row = g.bar.goto_row = g.bar.scroll_to_row = -1;
    snprintf(g.model, sizeof g.model, "%s", st->llm.model);
    show_code("Select a function from the list.", VIEW_ORIGINAL);
    tv_appendf(&g.chat, "Offline analysis. The model runs locally via %s at %s:%d.\n"
                        "Pick a function, then use Refactor / Overflows, or ask a question.\n"
                        "File > Settings changes the model server (Ollama, LM Studio or another local server).\n"
                        "Tick Agent mode to let the AI explore and annotate the open program by itself (you approve every edit).\n\n",
               llm_provider_name(st->llm.provider), st->llm.host, st->llm.port);
    if (!g.status[0]) set_status("Connecting to the Ghidra bridge at %s:%d ...", st->bridge_host, st->bridge_port);

    SetProcessDPIAware();
    screen = GetDC(NULL);
    g_dpi = GetDeviceCaps(screen, LOGPIXELSY);
    ReleaseDC(NULL, screen);
    rc.right = rc.right * g_dpi / 96;
    rc.bottom = rc.bottom * g_dpi / 96;

    memset(&wc, 0, sizeof wc);
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpszClassName = L"JixWindow";
    RegisterClassW(&wc);
    AdjustWindowRectEx(&rc, style, FALSE, exstyle);
    g_wnd = CreateWindowExW(exstyle, wc.lpszClassName, L"Jix - offline binary analysis",
                            style | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left,
                            rc.bottom - rc.top, NULL, NULL, inst, NULL);
    dc = GetDC(g_wnd);
    GetClientRect(g_wnd, &rc);

    g.zoom_applied = st->zoom_pct;
    g_font = nk_gdifont_create("Consolas", 15 * g_dpi * st->zoom_pct / (96 * 100));
    ctx = nk_gdi_init(g_font, dc, (unsigned)rc.right, (unsigned)rc.bottom);
    g_ctx = ctx;
    theme_apply(ctx);
    g_ui_t0 = (unsigned long)nb_now_ms();
    if (open_settings) sui_open();

    while (running) {
        MSG msg;
        int had_msg = 0, net;
        int busy = llm_busy(g.llm) || (g.rllm && llm_busy(g.rllm));
        /* The gradient, pulses and the start-up fade need frames of their own. Only while the window can be seen and used:
         * focused, working, or still fading in; a background or minimised window stays idle. */
        int animating = st->animations && !IsIconic(g_wnd) &&
                        (busy || GetForegroundWindow() == g_wnd || nb_now_ms() - g_ui_t0 < 700u);

        MsgWaitForMultipleObjects(0, NULL, FALSE, busy || g.decompiling ? 16 : animating ? 50 : 40, QS_ALLINPUT); /* the idle gradient is slow: 20 frames a second is smooth */
        nk_input_begin(ctx);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) running = 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            had_msg = 1;
        }
        nk_input_end(ctx);
        if (!running) break;

        net = pump_network();
        bridge_keepalive(&g.bridge, 60000u); /* the bridge drops a connection that is silent for 5 minutes */
        ws_tick();
        ann_tick();
        act_tick();
        if (llm_proc_supervise()) redraw = 2;
        mv_set_active(&g.mv, bridge_is_connected(&g.bridge) && g.ws.loaded[0] && strcmp(g.ws.state, "ready") == 0);
        mv_poll(&g.mv, nb_now_ms());
        {
            char page[520];
            if (mv_take_open_path(&g.mv, page, sizeof page)) open_external(page);
        }
        if (bridge_supervise()) redraw = 2;
        if (g.ag_answer) {
            ag_process_answer();
            redraw = 2;
        }
        if (g.ctx_act) {
            ctx_process();
            redraw = 2;
        }
        if (g.nw_open && g.agent && agent_state(g.agent) != AG_IDLE && nb_now_ms() >= g.nw_next_ms + 1500u) g.nw_stale = 1; /* live while the AI works */
        if (had_msg || net) redraw = 2;
        if (redraw > 0 || busy || animating || g.probe_bridge.state == PROBE_RUNNING || g.probe_model.state == PROBE_RUNNING) {
            int row_h = (int)ctx->style.font->height + 4;
            GetClientRect(g_wnd, &rc);
            if (rc.right > 0 && rc.bottom > 0) {
                draw_ui(ctx, rc.right, rc.bottom, row_h);
                draw_think(ctx, rc.right, rc.bottom, row_h);
                draw_notes(ctx, rc.right, rc.bottom, row_h);
                draw_annotate(ctx, rc.right, rc.bottom, row_h);
                if (g.act_open) {
                    int cleared = 0;
                    g.act_open = actui_window(ctx, rc.right, rc.bottom, row_h, &g.act, g.bridge.port, bridge_is_connected(&g.bridge), &cleared);
                    if (cleared) act_clear();
                }
                draw_callgraph(ctx, rc.right, rc.bottom, row_h);
                draw_palette(ctx, rc.right, rc.bottom, row_h);
                if (g.mv_sum_open) g.mv_sum_open = mapui_summaries(ctx, rc.right, rc.bottom, row_h, &g.mv, &g.settings.llm);
                draw_ctxmenu(ctx, rc.right, rc.bottom, row_h);
                draw_settings(ctx, rc.right, rc.bottom, row_h);
                nk_gdi_render(th_c(TH_BG));
            }
            if (redraw > 0) redraw--;
        }
        if (g.ws.action != ACT_NONE) {
            run_action(ctx);
            redraw = 2;
        }
    }

    agent_destroy(g.agent);
    bp_stop(&g.bp); /* a bridge started by Jix goes away with it */
    bp_stop(&g.lp); /* and so does the model server */
    bridge_shutdown(&g.bridge);
    llm_destroy(g.rllm);
    llm_destroy(g.llm);
    tv_free(&g.think);
    al_free(&g.act);
    cJSON_Delete(g.nw_notes);
    cJSON_Delete(g.nw_journal);
    free(g.report_text);
    mv_free(&g.mv);
    nb_net_shutdown();
    if (g.trace) fclose(g.trace);
    nk_gdifont_del(g_font);
    nk_gdi_shutdown();
    ReleaseDC(g_wnd, dc);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    OleUninitialize();
    return 0;
}
