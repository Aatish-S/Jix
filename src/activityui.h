/* Drawing for the "Agent activity" window: a live list of the tool calls an outside agent makes through Jix, and below it
 * the selected call written out (what it asked for, what Jix answered). A header included after nuklear.h and theme.h,
 * like mapui.h; the logic is in activity.c, and the off-screen render test draws this same function. */
#ifndef JIX_ACTIVITYUI_H
#define JIX_ACTIVITYUI_H

#include <stdio.h>
#include <string.h>

#include "activity.h"

static struct nk_color actui_color(const AlCall *c)
{
    if (c->state == AL_RUNNING) return th_c(TH_AMBER);
    if (c->state == AL_ERROR) return th_c(TH_RED);
    if (c->kind == AK_EDIT) return th_c(TH_VIOLET);
    if (c->kind == AK_NOTES || c->kind == AK_OPEN) return th_c(TH_CYAN);
    return th_c(TH_TEXT);
}

static float actui_char_w(const struct nk_context *ctx)
{
    static const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz ";
    const struct nk_user_font *font = ctx->style.font;
    float cw = font->width(font->userdata, font->height, sample, (int)sizeof sample - 1) / (float)(sizeof sample - 1);
    return cw > 1.0f ? cw : 7.0f;
}

/* The text of one call, wrapped to the pane width, one row per line. */
static void actui_lines(struct nk_context *ctx, TextView *tv, const char *id, float height, float width, int row_h)
{
    struct nk_list_view v;
    int cols = (int)((width - 34.0f) / actui_char_w(ctx)), i;
    float old_sp = ctx->style.window.spacing.y;
    tv_layout(tv, cols < 20 ? 20 : cols);
    nk_layout_row_dynamic(ctx, height > 40 ? height : 40, 1);
    ctx->style.window.spacing.y = 0;
    if (nk_list_view_begin(ctx, &v, id, NK_WINDOW_BORDER, row_h, tv->nlines)) {
        nk_layout_row_dynamic(ctx, (float)row_h, 1);
        for (i = v.begin; i < v.end && i < tv->nlines; i++) nk_text(ctx, tv->text + tv->start[i], (int)tv->length[i], NK_TEXT_LEFT);
        nk_list_view_end(&v);
    }
    ctx->style.window.spacing.y = old_sp;
}

/* Draws the window; returns 0 once the person has closed it. *clear is set when "Clear" was pressed. `port` is the bridge's
 * port (shown in the how-to-connect hint), `connected` whether Jix is connected to its bridge. */
static int actui_window(struct nk_context *ctx, int w, int h, int row_h, AlLog *a, int port, int connected, int *clear)
{
    float ww = w < 780 ? (float)w - 40 : 700, wh = h < 700 ? (float)h - 90 : 600;
    struct nk_rect bounds = nk_rect((float)w * 0.22f + 30, 60, ww, wh);
    int open = 1;
    if (nk_begin_titled(ctx, "agentlog", "Agent activity (live)", bounds,
                        NK_WINDOW_BORDER | NK_WINDOW_MOVABLE | NK_WINDOW_SCALABLE | NK_WINDOW_TITLE | NK_WINDOW_CLOSABLE |
                            NK_WINDOW_NO_SCROLLBAR)) {
        struct nk_rect r = nk_window_get_content_region(ctx);
        float rh = (float)row_h, sp = ctx->style.window.spacing.y;
        float ratio[3] = {0.16f, 0.30f, 0.54f};
        char line[512];
        int running = al_running(a);

        nk_layout_row(ctx, NK_DYNAMIC, rh + 4, 3, ratio);
        if (nk_button_label(ctx, "Clear")) *clear = 1;
        nk_checkbox_label(ctx, "Follow newest", &a->follow);
        if (nk_combo_begin_label(ctx, al_filter_label(a->filter), nk_vec2(300, (float)AL_FILTERS * (rh + 8) + 8))) {
            int f;
            nk_layout_row_dynamic(ctx, rh + 2, 1);
            for (f = 0; f < AL_FILTERS; f++)
                if (nk_combo_item_label(ctx, al_filter_label(f), NK_TEXT_LEFT)) a->filter = f;
            nk_combo_end(ctx);
        }

        al_summary(a, line, sizeof line);
        nk_layout_row_dynamic(ctx, rh, 1);
        nk_label_colored(ctx, line, NK_TEXT_LEFT, a->unsupported ? th_c(TH_RED) : running ? th_c(TH_AMBER) : th_c(TH_DIM));

        if (a->n == 0) {
            snprintf(line, sizeof line, "python jix_mcp.py --attach 127.0.0.1:%d --edits none", port);
            nk_layout_row_dynamic(ctx, rh * 5, 1);
            nk_label_colored_wrap(ctx, connected ? "Nothing yet. Every tool call an outside agent makes through Jix shows up here the moment it "
                                                   "makes it: what it asked for and what Jix answered. Edits are marked EDIT (violet) and "
                                                   "can be undone from Edit > Undo Last Edit. To watch an agent, start its MCP server "
                                                   "attached to this window:"
                                                 : "Jix is not connected to its Ghidra bridge, so there is nothing to watch yet (see the "
                                                   "status bar). Once it connects, start the agent's MCP server attached to this window:",
                                  th_c(TH_DIM));
            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, line, NK_TEXT_LEFT, th_c(TH_CYAN));
        } else {
            int shown = al_count_visible(a), i, row = 0;
            float avail = r.h - (rh + 4) - rh - rh - 7 * sp - 16, list_h, detail_h;
            struct nk_list_view v;
            long stamp = (a->rev * 1000L + a->n) * 8 + a->filter * 2 + (a->follow ? 1 : 0); /* new calls, or another filter or Follow switch */
            const AlCall *newest = al_newest_visible(a);
            list_h = avail * 0.42f > 70 ? avail * 0.42f : 70;
            detail_h = avail - list_h > 70 ? avail - list_h : 70;

            if (a->follow && newest) snprintf(a->sel, sizeof a->sel, "%s", newest->call);
            if (a->follow && stamp != a->list_stamp) { /* something changed: show the end of the list */
                /* nk_list_view scrolls in whole rows: start at the row that leaves the newest one at the bottom */
                int rowpx = (int)(rh + 2) + (int)sp, fit = (int)((list_h - 12.0f) / (float)rowpx);
                nk_group_set_scroll(ctx, "agentlog_list", 0, (nk_uint)((shown > fit ? shown - fit : 0) * rowpx));
            }
            a->list_stamp = stamp;

            nk_layout_row_dynamic(ctx, list_h, 1);
            if (nk_list_view_begin(ctx, &v, "agentlog_list", NK_WINDOW_BORDER, (int)(rh + 2), shown > 0 ? shown : 1)) {
                nk_layout_row_dynamic(ctx, rh + 2, 1);
                if (shown == 0) {
                    nk_label_colored(ctx, "No call matches this filter.", NK_TEXT_LEFT, th_c(TH_DIM));
                } else {
                    for (i = 0; i < a->n; i++) {
                        const AlCall *c = &a->calls[i];
                        struct nk_style_selectable *st = &ctx->style.selectable;
                        struct nk_color col = actui_color(c);
                        char text[600];
                        int sel;
                        if (!al_visible(a, c)) continue;
                        if (row < v.begin || row >= v.end) {
                            row++;
                            continue;
                        }
                        row++;
                        al_row_text(c, text, sizeof text);
                        sel = !strcmp(c->call, a->sel);
                        nk_style_push_color(ctx, &st->text_normal, col);
                        nk_style_push_color(ctx, &st->text_hover, col);
                        nk_style_push_color(ctx, &st->text_normal_active, col);
                        nk_style_push_color(ctx, &st->text_hover_active, col);
                        if (nk_selectable_text(ctx, text, (int)strlen(text), NK_TEXT_LEFT, &sel) && sel) {
                            snprintf(a->sel, sizeof a->sel, "%s", c->call);
                            a->follow = 0; /* a call picked by hand stays picked */
                        }
                        nk_style_pop_color(ctx);
                        nk_style_pop_color(ctx);
                        nk_style_pop_color(ctx);
                        nk_style_pop_color(ctx);
                    }
                }
                nk_list_view_end(&v);
            }

            nk_layout_row_dynamic(ctx, rh, 1);
            nk_label_colored(ctx, a->sel[0] ? "Selected call" : "Click a call to read it in full", NK_TEXT_LEFT, th_c(TH_VIOLET));
            {
                TextView *d = al_detail(a);
                if (strcmp(a->shown_call, a->sel) != 0) { /* a different call: start at its top */
                    nk_group_set_scroll(ctx, "agentlog_detail", 0, 0);
                    snprintf(a->shown_call, sizeof a->shown_call, "%s", a->sel);
                }
                actui_lines(ctx, d, "agentlog_detail", detail_h, r.w, row_h);
            }
        }
    }
    nk_end(ctx);
    if (nk_window_is_closed(ctx, "agentlog") || nk_window_is_hidden(ctx, "agentlog")) open = 0;
    return open;
}

#endif
