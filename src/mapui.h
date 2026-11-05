/* Drawing for the code map (the Map tab and the "Write summaries" window). A header included after nuklear.h and
 * theme.h, like theme.h itself: the logic is in mapview.c, and the same functions are drawn by the off-screen render
 * test, so what is checked there is what the app shows. */
#ifndef JIX_MAPUI_H
#define JIX_MAPUI_H

#include <stdio.h>
#include <string.h>

#include "mapview.h"

typedef struct {
    char go_addr[24];  /* set: show this function's code */
    int open_summaries;
} MapUiOut;

static float mapui_char_w(const struct nk_context *ctx)
{
    static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
    const struct nk_user_font *font = ctx->style.font;
    float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) / (float)(sizeof sample - 1);
    return cw > 1.0f ? cw : 7.0f;
}

/* Height of a wrapped label: the number of lines it needs at this width. */
static float mapui_wrap_h(const struct nk_context *ctx, const char *text, float width, int row_h)
{
    int cols = (int)((width - 24) / mapui_char_w(ctx)), len = (int)strlen(text), lines;
    if (cols < 16) cols = 16;
    lines = len / cols + 1 + (len % cols > cols / 2 ? 1 : 0);
    return (float)lines * ((float)row_h - 2) + 8;
}

static void mapui_dim(struct nk_context *ctx, const char *text)
{
    nk_label_colored(ctx, text, NK_TEXT_LEFT, th_c(TH_DIM));
}

static void mapui_dim_wrap(struct nk_context *ctx, const char *text)
{
    nk_label_colored_wrap(ctx, text, th_c(TH_DIM));
}

static void mapui_count(char *out, size_t n, int v)   /* 46000 -> "46,000" */
{
    char raw[24];
    int len, i, o = 0;
    snprintf(raw, sizeof raw, "%d", v);
    len = (int)strlen(raw);
    for (i = 0; i < len && o + 2 < (int)n; i++) {
        if (i > 0 && (len - i) % 3 == 0 && raw[i - 1] != '-') out[o++] = ',';
        out[o++] = raw[i];
    }
    out[o] = '\0';
}

static const char *mapui_kind_name(MvKind k)
{
    switch (k) {
    case MVK_DIR: return "folder";
    case MVK_FILE: return "class";
    case MVK_FUNC: return "function";
    case MVK_IMPORT: return "imported function";
    default: return "";
    }
}

/* One line of the tree or of the search results. */
static void mapui_row_text(const MvRow *r, int hit, char *out, size_t n)
{
    char tags[64] = "";
    const char *mark = "   ";
    int indent = hit ? 0 : r->depth * 2;
    if (r->kind == MVK_MORE) {
        snprintf(out, n, "%*s%s (click to load)", indent, "", r->name);
        return;
    }
    if (!hit && (r->kind == MVK_DIR || r->kind == MVK_FILE) && r->children > 0) mark = r->expanded ? "-  " : "+  ";
    if (r->library) strncat(tags, "  [lib]", sizeof tags - strlen(tags) - 1);
    if (r->has_summary) strncat(tags, r->stale ? "  *old" : r->unverified ? "  *?" : "  *", sizeof tags - strlen(tags) - 1);
    if (hit) {
        const char *kind = r->kind == MVK_DIR ? "dir " : r->kind == MVK_FILE ? "class " : "fn ";
        snprintf(out, n, "%s%s   %s%s", kind, r->name, r->kind == MVK_FUNC ? r->path : "", tags);
    } else if (r->kind == MVK_FUNC && r->role[0]) {
        snprintf(out, n, "%*s%s%s  (%s)%s", indent, "", mark, r->name, r->role, tags);
    } else if (r->kind == MVK_FUNC || r->kind == MVK_IMPORT) {
        snprintf(out, n, "%*s%s%s%s", indent, "", mark, r->name, tags);
    } else {
        snprintf(out, n, "%*s%s%s%s%s", indent, "", mark, r->name, r->kind == MVK_FILE ? "" : "/", tags);
    }
}

static void mapui_details(struct nk_context *ctx, int row_h, MapView *mv, float w, MapUiOut *out)
{
    const MvDetail *d = &mv->detail;
    float rh = (float)row_h;
    char line[320];
    int i;
    if (!d->valid) {
        nk_layout_row_dynamic(ctx, rh * 3, 1);
        mapui_dim_wrap(ctx, mv->sel_id[0] ? "Loading..." : "Pick a folder, class or function above to read what the map knows about it.");
        return;
    }
    nk_layout_row_dynamic(ctx, rh, 1);
    nk_label_colored(ctx, d->row.name, NK_TEXT_LEFT, th_c(TH_CYAN));
    if (d->row.kind == MVK_FUNC || d->row.kind == MVK_IMPORT) {
        char size[24] = "";
        if (d->row.size) snprintf(size, sizeof size, "  %u bytes", d->row.size);
        snprintf(line, sizeof line, "%s  %s%s%s%s", mapui_kind_name(d->row.kind), d->row.addr, size, d->row.role[0] ? "  role: " : "", d->row.role);
    } else {
        snprintf(line, sizeof line, "%s  %d inside%s", mapui_kind_name(d->row.kind), d->children_total, d->row.library ? "  (library code)" : "");
    }
    mapui_dim(ctx, line);
    if (d->row.path[0] && d->row.kind != MVK_FUNC && strcmp(d->row.path, d->row.name) != 0) {
        nk_layout_row_dynamic(ctx, rh, 1);
        mapui_dim(ctx, d->row.path);
    }
    if (d->summary[0]) {
        nk_layout_row_dynamic(ctx, mapui_wrap_h(ctx, d->summary, w, row_h), 1);
        nk_label_wrap(ctx, d->summary);
        snprintf(line, sizeof line, "written by %s%s%s", d->model[0] ? d->model : "a local model",
                 d->row.stale ? " - the code has changed since" : "", d->row.unverified ? " - mentions something not in the code" : "");
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, d->row.stale || d->row.unverified ? th_c(TH_AMBER) : th_c(TH_DIM));
    } else if (d->row.kind != MVK_IMPORT) {
        nk_layout_row_dynamic(ctx, rh, 1);
        mapui_dim(ctx, "No summary yet.");
    }
    {
        int can_go = (d->row.kind == MVK_FUNC && d->row.addr[0]);
        int can_pin = d->row.kind == MVK_FUNC && d->summary[0];
        int can_write = d->row.kind != MVK_IMPORT;
        nk_layout_row_dynamic(ctx, rh + 4, 3);
        if (!can_go) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, "Go to code") && can_go) snprintf(out->go_addr, sizeof out->go_addr, "%s", d->row.addr);
        if (!can_go) nk_widget_disable_end(ctx);
        if (!can_pin) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, "Save as note") && can_pin) mv_pin(mv);
        if (!can_pin) nk_widget_disable_end(ctx);
        if (!can_write) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, "Summarise...") && can_write) {
            mv->opts.scope = MV_SCOPE_SELECTED;
            mv_opts_changed(mv);
            out->open_summaries = 1;
        }
        if (!can_write) nk_widget_disable_end(ctx);
    }
    if (d->row.kind == MVK_FUNC) {
        snprintf(line, sizeof line, "Called by (%d)", d->caller_total);
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, th_c(TH_VIOLET));
        if (!d->ncallers) mapui_dim(ctx, d->caller_total ? "(not listed)" : "nobody in this program");
        for (i = 0; i < d->ncallers; i++) {
            int sel = 0;
            snprintf(line, sizeof line, "  %s  %s%s", d->callers[i].addr, d->callers[i].name, d->callers[i].library ? "  [lib]" : "");
            nk_layout_row_dynamic(ctx, rh, 1);
            if (nk_selectable_label(ctx, line, NK_TEXT_LEFT, &sel) && sel) mv_reveal(mv, d->callers[i].id);
        }
        if (d->caller_total > d->ncallers) {
            snprintf(line, sizeof line, "  ... and %d more", d->caller_total - d->ncallers);
            nk_layout_row_dynamic(ctx, rh, 1);
            mapui_dim(ctx, line);
        }
        snprintf(line, sizeof line, "Calls (%d)", d->callee_total);
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, th_c(TH_VIOLET));
        if (!d->ncallees) mapui_dim(ctx, "nothing in this program");
        for (i = 0; i < d->ncallees; i++) {
            int sel = 0;
            snprintf(line, sizeof line, "  %s  %s%s", d->callees[i].addr, d->callees[i].name, d->callees[i].library ? "  [lib]" : "");
            nk_layout_row_dynamic(ctx, rh, 1);
            if (nk_selectable_label(ctx, line, NK_TEXT_LEFT, &sel) && sel) mv_reveal(mv, d->callees[i].id);
        }
        if (d->callee_total > d->ncallees) {
            snprintf(line, sizeof line, "  ... and %d more", d->callee_total - d->ncallees);
            nk_layout_row_dynamic(ctx, rh, 1);
            mapui_dim(ctx, line);
        }
    }
}

/* The Map tab. `body_h` is the height left under the tab switch. */
static void mapui_pane(struct nk_context *ctx, int row_h, MapView *mv, float body_h, MapUiOut *out)
{
    struct nk_rect r = nk_window_get_content_region(ctx);
    float sp = ctx->style.window.spacing.y, rh = (float)row_h;
    char line[320], a[24], b[24], c[24];

    if (!mv->active) {
        nk_layout_row_dynamic(ctx, rh * 3, 1);
        mapui_dim_wrap(ctx, "Open a program to see its code map: every class and function, who calls whom, and short summaries.");
        return;
    }
    if (mv->state == MV_UNKNOWN) {
        nk_layout_row_dynamic(ctx, rh, 1);
        mapui_dim(ctx, "Looking for a saved map...");
        return;
    }
    if (mv->state == MV_IDLE || mv->state == MV_ERROR) {
        nk_layout_row_dynamic(ctx, rh * 6, 1);
        if (mv->state == MV_ERROR) {
            snprintf(line, sizeof line, "The map could not be built: %s", mv->error);
            nk_label_colored_wrap(ctx, line, th_c(TH_RED));
        } else {
            mapui_dim_wrap(ctx, "This program has no code map yet. The map lists its classes and functions and who calls whom, built from "
                                "Ghidra's own data (no AI is involved). A program with tens of thousands of functions takes about 15 seconds.");
        }
        nk_layout_row_dynamic(ctx, rh + 8, 1);
        if (nk_button_label(ctx, mv->state == MV_ERROR ? "Try again" : "Build the code map")) mv_build(mv, 0);
        if (mv->msg[0]) {
            nk_layout_row_dynamic(ctx, rh * 2, 1);
            nk_label_colored_wrap(ctx, mv->msg, th_c(TH_AMBER));
        }
        return;
    }
    if (mv->state == MV_BUILDING) {
        nk_size done = (nk_size)(mv->progress_total > 0 ? mv->progress_done : 0), total = (nk_size)(mv->progress_total > 0 ? mv->progress_total : 1);
        mapui_count(a, sizeof a, mv->progress_done);
        mapui_count(b, sizeof b, mv->progress_total);
        snprintf(line, sizeof line, "Building the map: %s of about %s functions...", a, b);
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label(ctx, line, NK_TEXT_LEFT);
        nk_layout_row_dynamic(ctx, rh * 0.8f, 1);
        nk_prog(ctx, done, total, nk_false);
        nk_layout_row_dynamic(ctx, rh, 1);
        if (nk_button_label(ctx, "Cancel")) mv_stop(mv);
        return;
    }

    /* ready */
    {
        float det_h = body_h * 0.45f, list_h;
        float fixed = 2 * rh + (rh + 4) + 4 * sp + (mv->msg[0] ? rh + sp : 0) + 10;
        int searching = mv->search[0] != '\0', count = searching ? mv->nhits : mv->nrows, i;
        struct nk_list_view v;
        if (det_h < 140) det_h = 140;
        if (det_h > 360) det_h = 360;
        list_h = body_h - fixed - det_h;
        if (list_h < 90) {
            list_h = 90;
            det_h = body_h - fixed - list_h;
            if (det_h < 60) det_h = 60;
        }
        (void)r;

        mapui_count(a, sizeof a, mv->functions);
        mapui_count(b, sizeof b, mv->classes);
        mapui_count(c, sizeof c, mv->summaries);
        if (mv->search[0] && mv->hits_total > mv->nhits)
            snprintf(line, sizeof line, "Showing %d of %d matches - type more to narrow them", mv->nhits, mv->hits_total);
        else if (mv->search[0])
            snprintf(line, sizeof line, "%d match%s", mv->nhits, mv->nhits == 1 ? "" : "es");
        else
            snprintf(line, sizeof line, "%s functions, %s classes, %s summaries%s", a, b, c, mv->stale_names ? "  (names edited since)" : "");
        nk_layout_row_dynamic(ctx, rh, 1);
        mapui_dim(ctx, line);
        {
            float find_ratio[2] = {0.14f, 0.86f};
            nk_layout_row(ctx, NK_DYNAMIC, rh, 2, find_ratio);
            mapui_dim(ctx, "Find");
            nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, mv->search, sizeof mv->search, nk_filter_default);
        }
        nk_layout_row_dynamic(ctx, rh + 4, 3);
        if (nk_button_label(ctx, "Summaries...")) out->open_summaries = 1;
        if (nk_button_label(ctx, "Export map.html")) mv_export(mv);
        if (nk_button_label(ctx, "Rebuild")) mv_build(mv, 1);
        if (mv->msg[0]) {
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, mv->msg, NK_TEXT_LEFT, th_c(TH_AMBER));
        }

        if (!searching && mv->scroll_row >= 0) {               /* bring a revealed item into sight, a few rows from the top */
            int top = mv->scroll_row - 3;
            nk_group_set_scroll(ctx, "maptree", 0, (nk_uint)((top < 0 ? 0 : top) * (row_h + (int)sp)));
            mv->scroll_row = -1;
        }
        nk_layout_row_dynamic(ctx, list_h, 1);
        if (nk_list_view_begin(ctx, &v, "maptree", NK_WINDOW_BORDER, row_h, count > 0 ? count : 1)) {
            nk_layout_row_dynamic(ctx, rh, 1);
            if (searching && mv->nhits == 0) {
                mapui_dim(ctx, mv->searching ? "Searching..." : "Nothing matches.");
            } else {
                for (i = v.begin; i < v.end && i < count; i++) {
                    MvRow *row = searching ? &mv->hits[i] : &mv->rows[i];
                    int sel = row->kind != MVK_MORE && strcmp(row->id, mv->sel_id) == 0;
                    mapui_row_text(row, searching, line, sizeof line);
                    if (nk_selectable_label(ctx, line, NK_TEXT_LEFT, &sel) && sel) {
                        if (searching) {
                            snprintf(mv->msg, sizeof mv->msg, "%s", "");
                            mv->search[0] = '\0';                  /* show the hit in the tree */
                            mv_reveal(mv, row->id);
                        } else if (row->kind == MVK_MORE) {
                            mv_toggle(mv, i);
                        } else {
                            mv_select(mv, row->id);
                            mv_toggle(mv, i);
                        }
                    }
                }
            }
            nk_list_view_end(&v);
        }
        nk_layout_row_dynamic(ctx, det_h, 1);
        if (nk_group_begin(ctx, "mapdetail", NK_WINDOW_BORDER)) {
            struct nk_rect gr = nk_window_get_content_region(ctx);
            mapui_details(ctx, row_h, mv, gr.w, out);
            nk_group_end(ctx);
        }
    }
}

static void mapui_choice_kind(struct nk_context *ctx, int row_h, MapView *mv, const char *label, int bit)
{
    int on = (mv->opts.kinds & bit) != 0, now;
    nk_layout_row_dynamic(ctx, (float)row_h, 1);
    now = nk_check_label(ctx, label, on);
    if (now != on) {
        mv->opts.kinds = now ? (mv->opts.kinds | bit) : (mv->opts.kinds & ~bit);
        mv_opts_changed(mv);
    }
}

/* The "Write summaries" window. Returns 0 once it was closed. */
static int mapui_summaries(struct nk_context *ctx, int w, int h, int row_h, MapView *mv, const LlmConfig *llm)
{
    float ww = w < 700 ? (float)w - 40 : 600, wh = h < 780 ? (float)h - 60 : 720;
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 40, 30, ww, wh);
    float rh = (float)row_h;
    int open = 1;
    if (nk_begin_titled(ctx, "mapsum", "Write summaries", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE)) {
        struct nk_rect gr = nk_window_get_content_region(ctx);
        const MvJob *job = &mv->job;
        char line[400], dur[40], a[24], b[24], base[200];
        int running = job->running, scope = (int)mv->opts.scope, shown;

        mv_base_url(llm, base, sizeof base);
        snprintf(line, sizeof line, "Model: %s", llm->model[0] ? llm->model : "(whatever is loaded)");
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label(ctx, line, NK_TEXT_LEFT);
        snprintf(line, sizeof line, "%s  (File > Settings > Connections)", base);
        nk_layout_row_dynamic(ctx, rh, 1);
        mapui_dim(ctx, line);

        if (running) nk_widget_disable_begin(ctx);
        nk_layout_row_dynamic(ctx, rh + 2, 1);
        nk_label_colored(ctx, "What to summarise", NK_TEXT_LEFT, th_c(TH_VIOLET));
        nk_layout_row_dynamic(ctx, rh, 1);
        if (nk_option_label(ctx, "The program's own code (leaves out well-known libraries)", scope == MV_SCOPE_APP)) scope = MV_SCOPE_APP;
        nk_layout_row_dynamic(ctx, rh, 1);
        if (nk_option_label(ctx, "The whole program, libraries included", scope == MV_SCOPE_ALL)) scope = MV_SCOPE_ALL;
        nk_layout_row_dynamic(ctx, rh, 1);
        if (nk_option_label(ctx, "Only the folder, class or function selected in the Map tab", scope == MV_SCOPE_SELECTED)) scope = MV_SCOPE_SELECTED;
        if (scope != (int)mv->opts.scope) {
            mv->opts.scope = (MvScope)scope;
            mv_opts_changed(mv);
        }
        mv_scope_label(mv, line, sizeof line);
        if (mv->opts.scope == MV_SCOPE_SELECTED) {
            char full[460];
            snprintf(full, sizeof full, "Selected: %s", line);
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, full, NK_TEXT_LEFT, mv_can_start(mv) || running ? th_c(TH_CYAN) : th_c(TH_AMBER));
        }

        nk_layout_row_dynamic(ctx, rh + 2, 1);
        nk_label_colored(ctx, "What to write", NK_TEXT_LEFT, th_c(TH_VIOLET));
        mapui_choice_kind(ctx, row_h, mv, "One line for each function", MV_K_FUNCS);
        mapui_choice_kind(ctx, row_h, mv, "A paragraph for each class", MV_K_CLASSES);
        mapui_choice_kind(ctx, row_h, mv, "A paragraph for each folder", MV_K_FOLDERS);
        mapui_choice_kind(ctx, row_h, mv, "An overview of the whole program", MV_K_OVERVIEW);

        {
            float ratio[5] = {0.30f, 0.17f, 0.17f, 0.17f, 0.19f};
            static const int picks[3] = {10, 100, 1000};
            int i, before = mv->opts.limit;
            nk_layout_row(ctx, NK_DYNAMIC, rh + 4, 5, ratio);
            nk_label(ctx, mv->opts.limit ? "Stop after:" : "Stop after: none", NK_TEXT_LEFT);
            for (i = 0; i < 3; i++) {
                snprintf(line, sizeof line, "%d", picks[i]);
                if (nk_button_label(ctx, line)) mv->opts.limit = picks[i];
            }
            if (nk_button_label(ctx, "No limit")) mv->opts.limit = 0;
            nk_layout_row_dynamic(ctx, rh + 4, 1);
            nk_property_int(ctx, "#Number of summaries:", 0, &mv->opts.limit, 100000, 10, 5.0f);
            if (mv->opts.limit != before) mv_opts_changed(mv);
        }
        nk_layout_row_dynamic(ctx, rh, 1);
        {
            int force = nk_check_label(ctx, "Rewrite summaries that already exist", mv->opts.force);
            if (force != mv->opts.force) {
                mv->opts.force = force;
                mv_opts_changed(mv);
            }
        }
        if (running) nk_widget_disable_end(ctx);

        /* the estimate */
        if (mv->plan.error[0]) {
            snprintf(line, sizeof line, "Could not count: %s", mv->plan.error);
            nk_layout_row_dynamic(ctx, rh * 2, 1);
            nk_label_colored_wrap(ctx, line, th_c(TH_RED));
        } else if (!mv->opts.kinds) {
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, "Choose at least one thing to write.", NK_TEXT_LEFT, th_c(TH_AMBER));
        } else if (mv->opts.scope == MV_SCOPE_SELECTED && !mv_can_start(mv) && !running) {
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, "Select a folder, class or function in the Map tab first.", NK_TEXT_LEFT, th_c(TH_AMBER));
        } else {
            mapui_count(a, sizeof a, mv->plan.to_write);
            mapui_count(b, sizeof b, mv->plan.up_to_date);
            mv_format_duration(mv->plan.estimate_s, dur, sizeof dur);
            if (mv->plan.rev == 0 && !mv->plan.valid && mv->plan.to_write == 0) snprintf(line, sizeof line, "Counting...");
            else snprintf(line, sizeof line, "%s%s to write (%d functions, %d classes, %d folders)  -  about %s.  %s already up to date.",
                          mv->plan.valid ? "" : "~", a, mv->plan.symbols, mv->plan.files, mv->plan.dirs, dur, b);
            nk_layout_row_dynamic(ctx, rh * 2 + 4, 1);
            nk_label_colored_wrap(ctx, line, mv->plan.valid ? th_c(TH_TEXT) : th_c(TH_DIM));
            if (mv->plan.valid && mv->plan.ngroups > 0) {       /* what the scope is really made of */
                char who[300] = "";
                size_t used = 0;
                int i;
                for (i = 0; i < mv->plan.ngroups && used < sizeof who - 60; i++) {
                    int w = snprintf(who + used, sizeof who - used, "%s%s %d", i ? ", " : "", mv->plan.group[i].name, mv->plan.group[i].count);
                    if (w < 0) break;
                    used += (size_t)w;
                }
                snprintf(line, sizeof line, "Mostly: %s%s.", who, mv->plan.group_count > mv->plan.ngroups ? ", and more" : "");
                if (mv->plan.generated > 0 && used < sizeof who) {
                    size_t n = strlen(line);
                    snprintf(line + n, sizeof line - n, "  %d generated functions are skipped.", mv->plan.generated);
                }
                if (mv->plan.retries > 0) {
                    size_t n = strlen(line);
                    snprintf(line + n, sizeof line - n, "  %d 'unclear' ones get a second try.", mv->plan.retries);
                }
                nk_layout_row_dynamic(ctx, rh * 3 + 4, 1);
                nk_label_colored_wrap(ctx, line, th_c(TH_DIM));
            }
            if (mv->plan.valid && mv->plan.estimate_s > 3600.0) {
                nk_layout_row_dynamic(ctx, rh * 2, 1);
                nk_label_colored_wrap(ctx, "A long run. Stopping keeps what is written. A limit or a narrower scope gives a quicker first try.",
                                      th_c(TH_AMBER));
            }
        }

        nk_layout_row_dynamic(ctx, rh + 8, 2);
        if (!mv_can_start(mv)) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, running ? "Running..." : "Start") && !running) mv_start_summaries(mv, llm);
        if (!mv_can_start(mv)) nk_widget_disable_end(ctx);
        if (!running) nk_widget_disable_begin(ctx);
        if (nk_button_label(ctx, "Stop")) mv_stop(mv);
        if (!running) nk_widget_disable_end(ctx);

        /* progress */
        shown = running || strcmp(job->state, "idle") != 0;
        if (shown) {
            nk_size done = (nk_size)(job->done + job->failed + job->skipped), total = (nk_size)(job->total > 0 ? job->total : 1);
            nk_layout_row_dynamic(ctx, rh * 0.8f, 1);
            nk_prog(ctx, done > total ? total : done, total, nk_false);
            mapui_count(a, sizeof a, job->done + job->failed + job->skipped);
            mapui_count(b, sizeof b, job->total);
            if (running && job->eta >= 0) mv_format_duration(job->eta, dur, sizeof dur);
            else if (running) snprintf(dur, sizeof dur, "working it out");
            else mv_format_duration((double)job->elapsed, dur, sizeof dur);
            snprintf(line, sizeof line, "%s: %s of %s   %d failed, %d skipped, %d not matching the code   %s%s",
                     running ? "Writing" : strcmp(job->state, "done") == 0 ? "Finished" : strcmp(job->state, "stopped") == 0 ? "Stopped"
                     : "Ended", a, b, job->failed, job->skipped, job->unverified, running ? "time left: " : "took ", dur);
            nk_layout_row_dynamic(ctx, rh * 2, 1);
            nk_label_wrap(ctx, line);
            if (running && job->current[0]) {
                snprintf(line, sizeof line, "Now: %s", job->current);
                nk_layout_row_dynamic(ctx, rh, 1);
                mapui_dim(ctx, line);
            }
            if (job->message[0]) {
                nk_layout_row_dynamic(ctx, mapui_wrap_h(ctx, job->message, gr.w, row_h), 1);
                nk_label_colored_wrap(ctx, job->message, strcmp(job->state, "error") == 0 ? th_c(TH_RED) : th_c(TH_DIM));
            }
        }
        if (mv->msg[0]) {
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, mv->msg, NK_TEXT_LEFT, th_c(TH_AMBER));
        }
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "mapsum") || nk_window_is_hidden(ctx, "mapsum")) open = 0;
    return open;
}

#endif
