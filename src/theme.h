#ifndef JIX_THEME_H
#define JIX_THEME_H

/* Look of the window: a dark violet/cyan palette, rounded widgets, an animated gradient banner, a status bar with a pulsing
 * dot and a start-up fade. Header only; include after nuklear.h. The motion comes from anim.h and costs nothing when
 * animations are off (every function then draws a still frame). */

#include <stdio.h>
#include <string.h>

#include "anim.h"

static const AnimRgb TH_BG = {13, 15, 23};
static const AnimRgb TH_PANEL = {20, 23, 34};
static const AnimRgb TH_RAISED = {30, 34, 52};
static const AnimRgb TH_BORDER = {46, 52, 76};
static const AnimRgb TH_TEXT = {226, 229, 240};
static const AnimRgb TH_DIM = {138, 144, 168};
static const AnimRgb TH_VIOLET = {139, 92, 246};
static const AnimRgb TH_CYAN = {34, 211, 238};
static const AnimRgb TH_PINK = {244, 114, 182};
static const AnimRgb TH_GREEN = {74, 222, 128};
static const AnimRgb TH_AMBER = {251, 191, 36};
static const AnimRgb TH_RED = {248, 113, 113};

/* the colours the banner and the glow lines cycle through */
static const AnimRgb TH_RING[4] = {{139, 92, 246}, {34, 211, 238}, {244, 114, 182}, {139, 92, 246}};

typedef struct {
    int bridge;           /* 0 offline, 1 starting, 2 connected */
    int busy;             /* the AI (or a model) is working */
    int animate;          /* View > Animations */
    const char *provider; /* "LM Studio" ... */
    const char *model;
    int model_state;      /* built-in model: 0 not managed by Jix, 1 starting, 2 ready, 3 failed or missing */
} ThemeState;

static struct nk_color th_c(AnimRgb c) { return nk_rgb(c.r, c.g, c.b); }
static struct nk_color th_ca(AnimRgb c, int a) { return nk_rgba(c.r, c.g, c.b, a); }

static void theme_apply(struct nk_context *ctx)
{
    struct nk_color t[NK_COLOR_COUNT];
    memset(t, 0, sizeof t);
    t[NK_COLOR_TEXT] = th_c(TH_TEXT);
    t[NK_COLOR_WINDOW] = th_c(TH_PANEL);
    t[NK_COLOR_HEADER] = th_c(TH_RAISED);
    t[NK_COLOR_BORDER] = th_c(TH_BORDER);
    t[NK_COLOR_BUTTON] = nk_rgb(38, 43, 66);
    t[NK_COLOR_BUTTON_HOVER] = nk_rgb(56, 62, 96);
    t[NK_COLOR_BUTTON_ACTIVE] = th_c(TH_VIOLET);
    t[NK_COLOR_TOGGLE] = nk_rgb(26, 29, 44);
    t[NK_COLOR_TOGGLE_HOVER] = nk_rgb(44, 50, 76);
    t[NK_COLOR_TOGGLE_CURSOR] = th_c(TH_CYAN);
    t[NK_COLOR_SELECT] = th_c(TH_PANEL);
    t[NK_COLOR_SELECT_ACTIVE] = nk_rgb(66, 54, 118);
    t[NK_COLOR_SLIDER] = nk_rgb(26, 29, 44);
    t[NK_COLOR_SLIDER_CURSOR] = th_c(TH_VIOLET);
    t[NK_COLOR_SLIDER_CURSOR_HOVER] = nk_rgb(160, 120, 255);
    t[NK_COLOR_SLIDER_CURSOR_ACTIVE] = th_c(TH_CYAN);
    t[NK_COLOR_PROPERTY] = nk_rgb(26, 29, 44);
    t[NK_COLOR_EDIT] = nk_rgb(15, 17, 27);
    t[NK_COLOR_EDIT_CURSOR] = th_c(TH_CYAN);
    t[NK_COLOR_COMBO] = nk_rgb(26, 29, 44);
    t[NK_COLOR_CHART] = nk_rgb(26, 29, 44);
    t[NK_COLOR_CHART_COLOR] = th_c(TH_VIOLET);
    t[NK_COLOR_CHART_COLOR_HIGHLIGHT] = th_c(TH_PINK);
    t[NK_COLOR_SCROLLBAR] = nk_rgb(17, 19, 29);
    t[NK_COLOR_SCROLLBAR_CURSOR] = nk_rgb(62, 68, 102);
    t[NK_COLOR_SCROLLBAR_CURSOR_HOVER] = nk_rgb(86, 94, 138);
    t[NK_COLOR_SCROLLBAR_CURSOR_ACTIVE] = th_c(TH_VIOLET);
    t[NK_COLOR_TAB_HEADER] = th_c(TH_RAISED);
    t[NK_COLOR_KNOB] = nk_rgb(26, 29, 44);
    t[NK_COLOR_KNOB_CURSOR] = th_c(TH_VIOLET);
    t[NK_COLOR_KNOB_CURSOR_HOVER] = nk_rgb(160, 120, 255);
    t[NK_COLOR_KNOB_CURSOR_ACTIVE] = th_c(TH_CYAN);
    nk_style_from_table(ctx, t);

    /* softer shapes */
    ctx->style.window.rounding = 8.0f;
    ctx->style.window.group_border = 1.0f;
    ctx->style.window.border = 1.0f;
    ctx->style.button.rounding = 6.0f;
    ctx->style.button.border = 1.0f;
    ctx->style.button.border_color = th_c(TH_BORDER);
    ctx->style.contextual_button.rounding = 4.0f;
    ctx->style.menu_button.rounding = 4.0f;
    ctx->style.edit.rounding = 6.0f;
    ctx->style.edit.border = 1.0f;
    ctx->style.edit.border_color = th_c(TH_BORDER);
    ctx->style.property.rounding = 6.0f;
    ctx->style.combo.rounding = 6.0f;
    ctx->style.combo.border = 1.0f;
    ctx->style.selectable.rounding = 4.0f;
    ctx->style.scrollv.rounding = 4.0f;
    ctx->style.scrollv.rounding_cursor = 4.0f;
    ctx->style.scrollv.border = 0.0f;
    ctx->style.scrollh.rounding = 4.0f;
    ctx->style.scrollh.rounding_cursor = 4.0f;
    ctx->style.scrollh.border = 0.0f;
    ctx->style.checkbox.border = 1.0f;
    ctx->style.checkbox.border_color = th_c(TH_BORDER);
    ctx->style.option.border = 1.0f;
    ctx->style.option.border_color = th_c(TH_BORDER);
}

/* A left-to-right gradient over `r`: `segs` blended slices, colours taken from the ring starting at `phase`. `dim` mixes
 * the result towards the background (1 = full colour). */
static void th_gradient(struct nk_command_buffer *cv, struct nk_rect r, float phase, float span, float dim, int segs)
{
    int k;
    float w = r.w / (float)segs;
    for (k = 0; k < segs; k++) {
        AnimRgb a = anim_mix(TH_BG, anim_ring(TH_RING, 4, phase + span * (float)k / (float)segs), dim);
        AnimRgb b = anim_mix(TH_BG, anim_ring(TH_RING, 4, phase + span * (float)(k + 1) / (float)segs), dim);
        nk_fill_rect_multi_color(cv, nk_rect(r.x + w * (float)k, r.y, w + 1.0f, r.h), th_c(a), th_c(b), th_c(b), th_c(a));
    }
}

static float th_text_w(const struct nk_user_font *f, const char *s) { return f->width(f->userdata, f->height, s, (int)strlen(s)); }

static void th_text(struct nk_command_buffer *cv, const struct nk_user_font *f, float x, float y, float w, const char *s, AnimRgb c)
{
    nk_draw_text(cv, nk_rect(x, y, w, f->height + 2.0f), s, (int)strlen(s), f, nk_rgba(0, 0, 0, 0), th_c(c));
}

/* A small rounded label with a coloured dot (opaque: GDI cannot blend rounded rectangles). Returns its width. */
static float th_chip(struct nk_command_buffer *cv, const struct nk_user_font *f, float right, float y, float h, AnimRgb dot,
                     float dot_pulse, const char *label)
{
    float tw = th_text_w(f, label), pad = 10.0f, d = 8.0f, w = pad + d + 6.0f + tw + pad, x = right - w;
    float glow = d + 6.0f * dot_pulse;
    nk_fill_rect(cv, nk_rect(x, y, w, h), h / 2.0f, nk_rgb(16, 18, 29));
    nk_stroke_rect(cv, nk_rect(x, y, w, h), h / 2.0f, 1.0f, th_c(anim_mix(TH_BORDER, dot, 0.35f)));
    if (dot_pulse > 0.0f) nk_fill_circle(cv, nk_rect(x + pad + d / 2.0f - glow / 2.0f, y + h / 2.0f - glow / 2.0f, glow, glow),
                                         th_c(anim_mix(TH_BG, dot, 0.35f)));
    nk_fill_circle(cv, nk_rect(x + pad, y + h / 2.0f - d / 2.0f, d, d), th_c(dot));
    th_text(cv, f, x + pad + d + 6.0f, y + (h - f->height) / 2.0f, tw + 4.0f, label, TH_TEXT);
    return w;
}

/* The header band: an animated gradient, the wordmark, and chips for the bridge, the model and what the AI is doing. */
static void theme_banner(struct nk_context *ctx, struct nk_rect b, unsigned long now, const ThemeState *s)
{
    struct nk_command_buffer *cv = nk_window_get_canvas(ctx);
    const struct nk_user_font *f = ctx->style.font;
    float phase = s->animate ? anim_loop(now, s->busy ? 3200 : 16000) : 0.07f;
    float fh = f->height, x = b.x + 16.0f, chip_h = fh + 8.0f, right = b.x + b.w - 12.0f, cy = b.y + (b.h - chip_h) / 2.0f;
    AnimRgb white = {255, 255, 255}, bridge_dot = s->bridge == 2 ? TH_GREEN : s->bridge == 1 ? TH_AMBER : TH_RED;
    char label[160];
    float w;

    th_gradient(cv, b, phase, 0.85f, 0.62f, 28);
    if (s->animate && s->busy) { /* a bright band sweeps across while the AI works */
        float sx = b.x - 180.0f + (b.w + 360.0f) * anim_loop(now, 1500);
        float x0 = sx < b.x ? b.x : sx, x1 = sx + 180.0f > b.x + b.w ? b.x + b.w : sx + 180.0f;
        if (x1 > x0) {
            nk_fill_rect(cv, nk_rect(x0, b.y, x1 - x0, b.h), 0.0f, nk_rgba(255, 255, 255, 38));
            if (x1 - x0 > 60.0f) nk_fill_rect(cv, nk_rect(x0 + (x1 - x0) / 4.0f, b.y, (x1 - x0) / 2.0f, b.h), 0.0f, nk_rgba(255, 255, 255, 30));
        }
    }
    /* wordmark: faux bold by drawing twice, with a soft shadow */
    th_text(cv, f, x + 1.0f, b.y + (b.h - fh) / 2.0f + 1.0f, 80.0f, "J I X", TH_BG);
    th_text(cv, f, x, b.y + (b.h - fh) / 2.0f, 80.0f, "J I X", white);
    th_text(cv, f, x + 1.0f, b.y + (b.h - fh) / 2.0f, 80.0f, "J I X", white);
    th_text(cv, f, x + th_text_w(f, "J I X") + 16.0f, b.y + (b.h - fh) / 2.0f, 360.0f, "offline binary analysis  /  local AI", anim_mix(white, TH_BG, 0.35f));

    /* right-aligned chips */
    snprintf(label, sizeof label, "Ghidra %s", s->bridge == 2 ? "connected" : s->bridge == 1 ? "starting" : "offline");
    w = th_chip(cv, f, right, cy, chip_h, bridge_dot, s->animate && s->bridge == 1 ? anim_pulse(now, 900) : 0.0f, label);
    right -= w + 8.0f;
    snprintf(label, sizeof label, "%s%s%s", s->provider ? s->provider : "", s->model && s->model[0] ? " / " : "", s->model ? s->model : "");
    if (label[0]) {
        AnimRgb model_dot = s->busy ? TH_CYAN : s->model_state == 1 ? TH_AMBER : s->model_state == 2 ? TH_GREEN : s->model_state == 3 ? TH_RED : TH_VIOLET;
        w = th_chip(cv, f, right, cy, chip_h, model_dot, s->animate && (s->busy || s->model_state == 1) ? anim_pulse(now, s->busy ? 700 : 900) : 0.0f, label);
        right -= w + 8.0f;
    }
    if (s->busy) th_chip(cv, f, right, cy, chip_h, TH_PINK, s->animate ? anim_pulse(now, 520) : 0.4f, "AI working");

    /* a glow line under it that runs the other way */
    th_gradient(cv, nk_rect(b.x, b.y + b.h - 2.0f, b.w, 2.0f), s->animate ? 1.0f - anim_loop(now, s->busy ? 2400 : 9000) : 0.5f, 1.0f, 1.0f, 28);
}

/* The bottom line: a pulsing dot (colour = state), the status text, and a moving bar along its top edge while busy. */
static void theme_statusbar(struct nk_context *ctx, struct nk_rect b, unsigned long now, const ThemeState *s, const char *text)
{
    struct nk_command_buffer *cv = nk_window_get_canvas(ctx);
    const struct nk_user_font *f = ctx->style.font;
    AnimRgb c = s->busy ? TH_CYAN : s->bridge == 2 ? TH_GREEN : s->bridge == 1 ? TH_AMBER : TH_RED;
    float pulse = s->animate ? anim_pulse(now, s->busy ? 700 : 2400) : 0.0f, d = 8.0f, glow = d + 7.0f * pulse;
    nk_fill_rect(cv, b, 4.0f, th_c(TH_RAISED));
    nk_fill_circle(cv, nk_rect(b.x + 12.0f + d / 2.0f - glow / 2.0f, b.y + b.h / 2.0f - glow / 2.0f, glow, glow), th_c(anim_mix(TH_RAISED, c, 0.30f)));
    nk_fill_circle(cv, nk_rect(b.x + 12.0f, b.y + b.h / 2.0f - d / 2.0f, d, d), th_c(c));
    th_text(cv, f, b.x + 12.0f + d + 10.0f, b.y + (b.h - f->height) / 2.0f, b.w - 40.0f, text, TH_DIM);
    if (s->busy) {
        float w = b.w * 0.22f, x = b.x - w + (b.w + w) * (s->animate ? anim_loop(now, 1300) : 0.5f);
        float x0 = x < b.x ? b.x : x, x1 = x + w > b.x + b.w ? b.x + b.w : x + w;
        if (x1 > x0) nk_fill_rect(cv, nk_rect(x0, b.y, x1 - x0, 2.0f), 0.0f, th_c(TH_CYAN));
    }
}

/* Start-up: the window fades in from the background colour. Call last, inside the root window. */
static void theme_fade_in(struct nk_context *ctx, struct nk_rect all, unsigned long elapsed_ms)
{
    int a = anim_fade_out_alpha(elapsed_ms, 650);
    if (a > 0) nk_fill_rect(nk_window_get_canvas(ctx), all, 0.0f, nk_rgba(TH_BG.r, TH_BG.g, TH_BG.b, a));
}

#endif
