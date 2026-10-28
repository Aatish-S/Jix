#ifndef JIX_ANIM_H
#define JIX_ANIM_H

/* Small animation helpers: easing, pulses, colour mixing and a looping gradient. No UI types, so they can be tested alone.
 * Times are milliseconds; every function is pure (the caller passes the clock). */

#include <math.h>

typedef struct {
    unsigned char r, g, b;
} AnimRgb;

static inline float anim_clamp01(float v) { return v < 0.0f ? 0.0f : v > 1.0f ? 1.0f : v; }

/* Fast start, soft landing: 0..1 -> 0..1. */
static inline float anim_ease_out(float t)
{
    float u = 1.0f - anim_clamp01(t);
    return 1.0f - u * u * u;
}

/* A smooth 0..1..0 wave with the given period; 0 at time 0. */
static inline float anim_pulse(unsigned long ms, unsigned long period_ms)
{
    float phase;
    if (period_ms == 0) return 0.0f;
    phase = (float)(ms % period_ms) / (float)period_ms;
    return 0.5f - 0.5f * cosf(phase * 6.2831853f);
}

/* 0..1 position that wraps around every `period_ms` (for a sweep that repeats). */
static inline float anim_loop(unsigned long ms, unsigned long period_ms)
{
    return period_ms ? (float)(ms % period_ms) / (float)period_ms : 0.0f;
}

static inline AnimRgb anim_mix(AnimRgb a, AnimRgb b, float t)
{
    AnimRgb o;
    t = anim_clamp01(t);
    o.r = (unsigned char)(a.r + (b.r - a.r) * t + 0.5f);
    o.g = (unsigned char)(a.g + (b.g - a.g) * t + 0.5f);
    o.b = (unsigned char)(a.b + (b.b - a.b) * t + 0.5f);
    return o;
}

/* A colour on a ring of `n` stops (the last blends back into the first); `t` wraps, so any real number works. */
static inline AnimRgb anim_ring(const AnimRgb *stops, int n, float t)
{
    float pos;
    int i;
    if (n <= 0) {
        AnimRgb black = {0, 0, 0};
        return black;
    }
    t -= floorf(t); /* 0 <= t < 1 */
    pos = t * (float)n;
    i = (int)pos;
    if (i >= n) i = n - 1;
    return anim_mix(stops[i], stops[(i + 1) % n], pos - (float)i);
}

/* Opacity (255 -> 0) of a cover that fades away over `duration_ms`; 0 once the time is up. */
static inline int anim_fade_out_alpha(unsigned long elapsed_ms, unsigned long duration_ms)
{
    if (duration_ms == 0 || elapsed_ms >= duration_ms) return 0;
    return (int)(255.0f * (1.0f - anim_ease_out((float)elapsed_ms / (float)duration_ms)) + 0.5f);
}

#endif
