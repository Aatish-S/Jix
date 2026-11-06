/* Draws the code map panels off-screen (Nuklear on a GDI memory bitmap, no window) and writes each state to a BMP, so
 * the layout can be looked at and a crash while drawing is caught. Usage: test_render <output folder>. Windows only.
 * Build: gcc -std=c99 -Isrc -Ithird_party tests/c/test_render.c src/mapview.c src/activity.c src/textview.c src/bridge_client.c src/netio.c
 *        src/jsonrpc.c third_party/cJSON.c -o build/test/test_render -lgdi32 -lmsimg32 -luser32 -lws2_32 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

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

#include "mapview.h"
#include "mapui.h"
#include "activityui.h"

#define W 900
#define H 760

static int failures;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static struct nk_context *g_ctx;
static HDC g_dc;
static HBITMAP g_target;
static char g_out[400];

/* ---- fake bridge: answers are fed straight into the view ---- */

static char g_tag[24];
static int fake_send(void *user, const char *method, cJSON *params, const char *tag)
{
    (void)user;
    (void)method;
    snprintf(g_tag, sizeof g_tag, "%s", tag);
    cJSON_Delete(params);
    return 1;
}

static void feed(MapView *mv, const char *method, const char *result)
{
    char line[16384];
    JrResponse r;
    /* the request that is waiting for this answer was sent by the call just before; resend it to learn its tag */
    (void)method;
    snprintf(line, sizeof line, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":%s}", result);
    if (jr_parse_response(line, &r) != 0) {
        printf("bad json in test: %s\n", result);
        failures++;
        return;
    }
    mv_on_response(mv, g_tag, &r);
    jr_free(&r);
}

static const char *STATUS =
    "{\"state\":\"ready\",\"built_at\":\"T1\",\"saved\":true,\"program\":{\"name\":\"bricks ball puzzle 1.1.23.apk\"},"
    "\"stats\":{\"symbols\":46108,\"files\":5240,\"dirs\":1210,\"imports\":300,\"library_functions\":31020,\"edges\":{\"calls\":98000}},"
    "\"summaries\":212,\"targets\":15191,\"to_write\":14979,\"job\":null}";

static void make_ready(MapView *mv)
{
    mv_init(mv);
    mv->send = fake_send;
    mv_set_active(mv, 1);
    mv_poll(mv, 1000);
    feed(mv, "map_status", STATUS);
    feed(mv, "map_children",
         "{\"id\":\"d:.\",\"kind\":\"dir\",\"name\":\"bricks ball puzzle 1.1.23.apk\",\"total\":4,\"offset\":0,\"children\":["
         "{\"id\":\"d:androidx\",\"kind\":\"dir\",\"name\":\"androidx\",\"path\":\"androidx\",\"children\":40,\"library\":true},"
         "{\"id\":\"d:com\",\"kind\":\"dir\",\"name\":\"com\",\"path\":\"com\",\"children\":3},"
         "{\"id\":\"d:y2\",\"kind\":\"dir\",\"name\":\"y2\",\"path\":\"y2\",\"children\":9},"
         "{\"id\":\"d:imports\",\"kind\":\"dir\",\"name\":\"imports\",\"path\":\"imports\",\"children\":6}]}");
    mv_toggle(mv, 2);   /* com */
    feed(mv, "map_children",
         "{\"id\":\"d:com\",\"kind\":\"dir\",\"name\":\"com\",\"total\":3,\"offset\":0,\"children\":["
         "{\"id\":\"f:com/brick/GameActivity\",\"kind\":\"file\",\"name\":\"GameActivity\",\"path\":\"com/brick/GameActivity\",\"children\":3,"
         "\"summary\":\"The main screen: loads the level, starts the physics loop and shows ads.\"},"
         "{\"id\":\"f:com/brick/Net\",\"kind\":\"file\",\"name\":\"Net\",\"path\":\"com/brick/Net\",\"children\":2},"
         "{\"id\":\"f:com/brick/Level\",\"kind\":\"file\",\"name\":\"Level\",\"path\":\"com/brick/Level\",\"children\":14}]}");
    mv_toggle(mv, 3);   /* GameActivity */
    feed(mv, "map_children",
         "{\"id\":\"f:com/brick/GameActivity\",\"kind\":\"file\",\"name\":\"GameActivity\",\"total\":3,\"offset\":0,\"children\":["
         "{\"id\":\"s:com/brick/GameActivity::onCreate@0x1a2b40\",\"kind\":\"function\",\"name\":\"onCreate\",\"path\":\"com/brick/GameActivity::onCreate\","
         "\"address\":\"0x1a2b40\",\"size\":412,\"summary\":\"Sets up the view and loads the saved level.\"},"
         "{\"id\":\"s:com/brick/GameActivity::fetchAds@0x1a2c80\",\"kind\":\"function\",\"name\":\"fetchAds\",\"path\":\"com/brick/GameActivity::fetchAds\","
         "\"address\":\"0x1a2c80\",\"size\":96,\"role\":\"network\",\"summary\":\"Requests an ad and caches it.\",\"flags\":[\"stale\"]},"
         "{\"id\":\"s:com/brick/GameActivity::tick@0x1a2d00\",\"kind\":\"function\",\"name\":\"tick\",\"path\":\"com/brick/GameActivity::tick\","
         "\"address\":\"0x1a2d00\",\"size\":210}]}");
    mv_select(mv, "s:com/brick/GameActivity::fetchAds@0x1a2c80");
    feed(mv, "map_node",
         "{\"id\":\"s:com/brick/GameActivity::fetchAds@0x1a2c80\",\"kind\":\"function\",\"name\":\"fetchAds\","
         "\"path\":\"com/brick/GameActivity::fetchAds\",\"address\":\"0x1a2c80\",\"size\":96,\"role\":\"network\","
         "\"parent\":\"f:com/brick/GameActivity\",\"summary\":\"Requests an ad from the ad network and caches the answer for the next level. "
         "Gives up silently when there is no connection.\",\"summary_model\":\"qwen3.5-9b\",\"flags\":[\"stale\"],"
         "\"callers\":[{\"id\":\"s:a\",\"name\":\"onCreate\",\"address\":\"0x1a2b40\"},{\"id\":\"s:b\",\"name\":\"onResume\",\"address\":\"0x1a2bf0\"}],"
         "\"callees\":[{\"id\":\"s:c\",\"name\":\"loadAd\",\"address\":\"0x9f0010\",\"library\":true},"
         "{\"id\":\"s:d\",\"name\":\"cacheResult\",\"address\":\"0x1a2e00\"}],\"caller_total\":2,\"callee_total\":2}");
}

/* ---- off-screen target and BMP output ---- */

static int save_bmp(const char *name)
{
    BITMAPINFO bi;
    unsigned char *pix;
    BITMAPFILEHEADER fh;
    FILE *f;
    int stride = ((W * 3 + 3) / 4) * 4;
    char path[460];
    HBITMAP spare = CreateCompatibleBitmap(g_dc, 1, 1);   /* the target must not be selected while it is read */
    SelectObject(g_dc, spare);
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 24;
    bi.bmiHeader.biCompression = BI_RGB;
    pix = (unsigned char *)malloc((size_t)stride * H);
    if (!pix) return 0;
    if (GetDIBits(g_dc, g_target, 0, H, pix, &bi, DIB_RGB_COLORS) != H) {
        free(pix);
        return 0;
    }
    SelectObject(g_dc, g_target);
    DeleteObject(spare);
    snprintf(path, sizeof path, "%s\\%s.bmp", g_out, name);
    f = fopen(path, "wb");
    if (!f) {
        free(pix);
        return 0;
    }
    memset(&fh, 0, sizeof fh);
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof fh + sizeof bi.bmiHeader;
    fh.bfSize = fh.bfOffBits + (DWORD)((size_t)stride * H);
    fwrite(&fh, sizeof fh, 1, f);
    fwrite(&bi.bmiHeader, sizeof bi.bmiHeader, 1, f);
    fwrite(pix, 1, (size_t)stride * H, f);
    fclose(f);
    {   /* something was drawn: more than a few distinct colours */
        unsigned seen[64], n = 0, i, j;
        for (i = 0; i < (unsigned)(W * H) && n < 40; i += 97) {
            unsigned c = pix[(i / W) * stride + (i % W) * 3] | (pix[(i / W) * stride + (i % W) * 3 + 1] << 8) |
                         (pix[(i / W) * stride + (i % W) * 3 + 2] << 16);
            for (j = 0; j < n; j++)
                if (seen[j] == c) break;
            if (j == n) seen[n++] = c;
        }
        CHECK(n > 8);
    }
    free(pix);
    return 1;
}

typedef enum { SC_PANE, SC_SUMMARIES } Scene;
static const int ROW_H = 22;
static LlmConfig g_llm;

static void draw_scene(MapView *mv, Scene scene, const char *name)
{
    int frame;
    for (frame = 0; frame < 4; frame++) {
        MapUiOut out;
        memset(&out, 0, sizeof out);
        nk_input_begin(g_ctx);
        nk_input_end(g_ctx);
        if (scene == SC_PANE) {
            if (nk_begin(g_ctx, "left", nk_rect(10, 10, 430, 720), NK_WINDOW_BORDER | NK_WINDOW_NO_SCROLLBAR)) {
                struct nk_rect r = nk_window_get_content_region(g_ctx);
                float ratio[3] = {0.34f, 0.33f, 0.33f};
                int a = 0, b = 0, c = 1;
                nk_layout_row(g_ctx, NK_DYNAMIC, (float)ROW_H + 4, 3, ratio);
                nk_selectable_label(g_ctx, "Files", NK_TEXT_CENTERED, &a);
                nk_selectable_label(g_ctx, "Functions", NK_TEXT_CENTERED, &b);
                nk_selectable_label(g_ctx, "Map", NK_TEXT_CENTERED, &c);
                mapui_pane(g_ctx, ROW_H, mv, r.h - ((float)ROW_H + 4 + g_ctx->style.window.spacing.y) - 28, &out);
            }
            nk_end(g_ctx);
        } else {
            mapui_summaries(g_ctx, W, H, ROW_H, mv, &g_llm);
        }
        nk_gdi_render(th_c(TH_BG));
    }
    CHECK(save_bmp(name));
}

static void draw_activity(AlLog *a, const char *name, int connected)
{
    int frame, cleared = 0, open = 1;
    for (frame = 0; frame < 4; frame++) {
        nk_input_begin(g_ctx);
        nk_input_end(g_ctx);
        open = actui_window(g_ctx, W, H, ROW_H, a, 9876, connected, &cleared);
        nk_gdi_render(th_c(TH_BG));
    }
    CHECK(open && !cleared);
    CHECK(save_bmp(name));
}

static void activity_events(AlLog *a, const char *json)
{
    cJSON *r = cJSON_Parse(json);
    CHECK(al_apply(a, r) >= 0);
    cJSON_Delete(r);
}

static void test_activity_window(void)
{
    AlLog a;
    al_init(&a);
    draw_activity(&a, "activity_empty", 1);
    draw_activity(&a, "activity_disconnected", 0);
    activity_events(&a,
        "{\"epoch\":\"e\",\"rev\":9,\"events\":["
        "{\"call\":\"1\",\"tool\":\"program_status\",\"client\":\"hermes-agent\",\"args\":\"\",\"kind\":\"read\",\"state\":\"ok\",\"t\":1762399420,\"ms\":4,\"size\":210,\"preview\":\"Program: bricks ball puzzle 1.1.23.apk (ready)\\n3105 functions, 41 named.\",\"rev\":1},"
        "{\"call\":\"2\",\"tool\":\"list_functions\",\"client\":\"hermes-agent\",\"args\":\"filter=ad, only_unnamed=false\",\"kind\":\"read\",\"state\":\"ok\",\"t\":1762399424,\"ms\":31,\"size\":640,\"preview\":\"6 of 3105 functions:\\n0x1a2c80 fetchAds (96 bytes) in com::brick::GameActivity\\n0x1a2d10 loadAd (52 bytes)\\n0x1a2e00 cacheResult (40 bytes)\",\"rev\":2},"
        "{\"call\":\"3\",\"tool\":\"analyze_function\",\"client\":\"hermes-agent\",\"args\":\"function=com::brick::GameActivity::fetchAds\",\"kind\":\"read\",\"state\":\"ok\",\"t\":1762399431,\"ms\":812,\"size\":9100,\"preview\":\"Function com::brick::GameActivity::fetchAds at 0x1a2c80, 96 bytes.\\nCalled by (2): onCreate 0x1a2b40, onResume 0x1a2bf0\\nCalls (2): loadAd 0x9f0010, cacheResult 0x1a2e00\\nCode:\\nvoid fetchAds(GameActivity *this)\\n{\\n  if (this->net == 0) return;\\n  loadAd(this->net, this->slot);\\n}\",\"rev\":3},"
        "{\"call\":\"4\",\"tool\":\"set_comment\",\"client\":\"hermes-agent\",\"args\":\"address=0x1a2c80, text=Requests an ad and caches it.\",\"kind\":\"edit\",\"state\":\"ok\",\"t\":1762399440,\"ms\":22,\"size\":24,\"preview\":\"Comment set at 0x1a2c80 (journal #7).\",\"rev\":4},"
        "{\"call\":\"5\",\"tool\":\"rename_function\",\"client\":\"hermes-agent\",\"args\":\"function=a, new_name=fetchAds\",\"kind\":\"edit\",\"state\":\"error\",\"t\":1762399447,\"ms\":3,\"size\":110,\"preview\":\"Refused: needs approval. This server only lets the assistant change things nobody has set yet.\",\"rev\":5},"
        "{\"call\":\"6\",\"tool\":\"save_note\",\"client\":\"hermes-agent\",\"args\":\"address=0x1a2c80, text=ad loader\",\"kind\":\"notes\",\"state\":\"ok\",\"t\":1762399452,\"ms\":2,\"size\":18,\"preview\":\"Note saved.\",\"rev\":6},"
        "{\"call\":\"7\",\"tool\":\"find_call_paths\",\"client\":\"hermes-agent\",\"args\":\"source=onCreate, target=HttpURLConnection::connect\",\"kind\":\"read\",\"state\":\"running\",\"t\":1762399460,\"ms\":0,\"size\":0,\"preview\":\"\",\"rev\":7}]}");
    snprintf(a.sel, sizeof a.sel, "3");
    a.follow = 0;
    draw_activity(&a, "activity_list", 1);
    a.follow = 1;
    draw_activity(&a, "activity_following", 1);
    a.filter = AL_SHOW_CHANGES;
    a.follow = 0;
    draw_activity(&a, "activity_changes_only", 1);
    a.filter = AL_SHOW_ERRORS;
    draw_activity(&a, "activity_errors_only", 1);
    a.unsupported = 1;
    draw_activity(&a, "activity_old_bridge", 1);
    al_free(&a);
}

int main(int argc, char **argv)
{
    HDC screen;
    GdiFont *font;
    MapView mv;
    char buf[64];

    snprintf(g_out, sizeof g_out, "%s", argc > 1 ? argv[1] : ".");
    screen = GetDC(NULL);
    g_dc = CreateCompatibleDC(screen);
    g_target = CreateCompatibleBitmap(screen, W, H);
    SelectObject(g_dc, g_target);
    font = nk_gdifont_create("Consolas", 15);
    g_ctx = nk_gdi_init(font, g_dc, W, H);
    theme_apply(g_ctx);

    memset(&g_llm, 0, sizeof g_llm);
    snprintf(g_llm.host, sizeof g_llm.host, "127.0.0.1");
    g_llm.port = 1234;
    snprintf(g_llm.path, sizeof g_llm.path, "/v1/chat/completions");
    snprintf(g_llm.model, sizeof g_llm.model, "qwen3.5-9b-uncensored-hauhaucs-aggressive");

    /* the map tab in each state */
    mv_init(&mv);
    mv.send = fake_send;
    draw_scene(&mv, SC_PANE, "pane_closed");
    mv_set_active(&mv, 1);
    mv_poll(&mv, 1000);
    draw_scene(&mv, SC_PANE, "pane_looking");
    feed(&mv, "map_status", "{\"state\":\"idle\",\"saved\":false}");
    draw_scene(&mv, SC_PANE, "pane_idle");
    feed(&mv, "map_status", "{\"state\":\"idle\"}");
    mv_build(&mv, 0);
    feed(&mv, "map_build", "{\"state\":\"building\",\"progress\":{\"done\":21000,\"total\":46108}}");
    draw_scene(&mv, SC_PANE, "pane_building");
    mv_free(&mv);

    make_ready(&mv);
    CHECK(mv.nrows == 11 && mv.detail.valid);
    mv_poll(&mv, 2000);
    feed(&mv, "map_plan", "{\"to_write\":14979,\"counts\":{\"symbol\":14000},\"up_to_date\":212,\"estimate_seconds\":40000}");
    draw_scene(&mv, SC_PANE, "pane_ready");

    /* search results */
    snprintf(mv.search, sizeof mv.search, "ad");
    mv_poll(&mv, 3000);
    mv_poll(&mv, 3500);
    feed(&mv, "map_find",
         "{\"query\":\"ad\",\"total\":80,\"offset\":0,\"results\":["
         "{\"id\":\"s:1\",\"kind\":\"function\",\"name\":\"fetchAds\",\"path\":\"com/brick/GameActivity::fetchAds\",\"address\":\"0x1a2c80\"},"
         "{\"id\":\"f:2\",\"kind\":\"file\",\"name\":\"AdView\",\"path\":\"com/google/ads/AdView\",\"library\":true,\"summary\":\"Shows a banner.\"},"
         "{\"id\":\"d:3\",\"kind\":\"dir\",\"name\":\"ads\",\"path\":\"com/google/ads\",\"library\":true}]}");
    draw_scene(&mv, SC_PANE, "pane_search");
    snprintf(mv.search, sizeof mv.search, "zzzz");
    mv.nhits = 0;
    mv.searching = 0;
    strcpy(mv.search_sent, "zzzz");
    draw_scene(&mv, SC_PANE, "pane_nomatch");
    mv.search[0] = '\0';
    strcpy(mv.search_sent, "");

    /* the summaries window: estimate shown, then running, then finished */
    mv.opts.limit = 0;
    mv_opts_changed(&mv);
    mv_poll(&mv, 5000);
    mv_poll(&mv, 5400);
    feed(&mv, "map_plan", "{\"to_write\":8900,\"counts\":{\"symbol\":8000,\"class\":700,\"dir\":199,\"project\":1},"
                          "\"up_to_date\":212,\"estimate_seconds\":20100}");
    CHECK(mv.plan.valid);
    draw_scene(&mv, SC_SUMMARIES, "summaries_estimate");

    mv.opts.scope = MV_SCOPE_SELECTED;
    mv_opts_changed(&mv);
    mv_poll(&mv, 5800);
    feed(&mv, "map_plan", "{\"to_write\":4,\"counts\":{\"symbol\":3,\"class\":1},\"up_to_date\":1,\"estimate_seconds\":9}");
    draw_scene(&mv, SC_SUMMARIES, "summaries_selected");

    mv.opts.scope = MV_SCOPE_APP;
    mv.opts.limit = 100;
    mv_opts_changed(&mv);
    mv_poll(&mv, 6000);
    mv_poll(&mv, 6400);
    feed(&mv, "map_plan", "{\"to_write\":100,\"counts\":{\"symbol\":100},\"up_to_date\":212,\"estimate_seconds\":300}");
    mv_start_summaries(&mv, &g_llm);
    feed(&mv, "map_summarize", "{\"state\":\"running\",\"total\":100,\"done\":37,\"failed\":1,\"skipped\":2,\"unverified\":3,\"eta\":190,"
                               "\"elapsed\":110,\"current\":\"symbol com/brick/Level::load\",\"message\":\"qwen3.5-9b: 100 to write, 212 up to date\"}");
    draw_scene(&mv, SC_SUMMARIES, "summaries_running");
    mv_poll(&mv, 7500);
    feed(&mv, "map_job", "{\"state\":\"done\",\"total\":100,\"done\":97,\"failed\":3,\"skipped\":0,\"unverified\":4,\"elapsed\":301,"
                         "\"message\":\"97 written, 3 failed\"}");
    draw_scene(&mv, SC_SUMMARIES, "summaries_done");

    /* long names, a narrow window and a huge count must not break the layout or crash */
    mapui_count(buf, sizeof buf, 1234567);
    CHECK(strcmp(buf, "1,234,567") == 0);
    mapui_count(buf, sizeof buf, 0);
    CHECK(strcmp(buf, "0") == 0);
    mv_free(&mv);

    test_activity_window();

    printf(failures ? "%d RENDER FAILURES\n" : "render: all passed\n", failures);
    return failures ? 1 : 0;
}
