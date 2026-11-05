/* Socket-level tests. Usage:
 *   test_net bridge <port>             talk to a (fake-backend) Ghidra bridge
 *   test_net dead <port>               connect to a closed port; must not block or crash
 *   test_net llm <port> <scenario>     scenario: tool | chunked | text | error | refactor-str
 * Exit 0 on success. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "analysis.h"
#include "bridge_client.h"
#include "probe.h"
#include "llm.h"

#ifdef _WIN32
#include <windows.h>
#define sleep_ms(x) Sleep(x)
#else
#include <unistd.h>
#define sleep_ms(x) usleep((x)*1000)
#endif

static int failures;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            failures++;                                                          \
        }                                                                        \
    } while (0)

#define DEADLINE_MS 8000u

static int bridge_wait(BridgeClient *b, BrEvent *ev, BrEventType want)
{
    uint64_t end = nb_now_ms() + DEADLINE_MS;
    while (nb_now_ms() < end) {
        if (bridge_poll(b, ev)) {
            if (ev->type == want) return 1;
            bridge_event_free(ev);
        }
        sleep_ms(2);
    }
    return 0;
}

static int run_bridge(int port)
{
    BridgeClient b;
    BrEvent ev;
    int id1, id2, id3, id4, got = 0;
    int seen_list = 0, seen_dec = 0, seen_err = 0, seen_info = 0;

    bridge_init(&b, "127.0.0.1", port);
    CHECK(bridge_request(&b, BR_REQ_INFO, "program_info", NULL, "") == -1); /* not connected yet */
    CHECK(bridge_wait(&b, &ev, BR_EV_CONNECTED));

    id1 = bridge_request(&b, BR_REQ_INFO, "program_info", NULL, "");
    id2 = bridge_request(&b, BR_REQ_LIST, "list_functions", cJSON_Parse("{\"limit\":10}"), "p0");
    id3 = bridge_request(&b, BR_REQ_DECOMPILE, "decompile", cJSON_Parse("{\"address\":\"0x10001000\"}"), "0x10001000");
    id4 = bridge_request(&b, BR_REQ_DECOMPILE, "decompile", cJSON_Parse("{\"address\":\"0xdead\"}"), "0xdead");
    CHECK(id1 > 0 && id2 > id1 && id3 > id2 && id4 > id3);

    while (got < 4 && bridge_wait(&b, &ev, BR_EV_RESPONSE)) {
        got++;
        if (ev.kind == BR_REQ_INFO) {
            seen_info = !ev.resp.is_error &&
                        cJSON_GetObjectItem(ev.resp.result, "name") != NULL;
        } else if (ev.kind == BR_REQ_LIST) {
            const cJSON *fns = cJSON_GetObjectItem(ev.resp.result, "functions");
            seen_list = cJSON_GetArraySize(fns) == 3 && strcmp(ev.tag, "p0") == 0;
        } else if (ev.kind == BR_REQ_DECOMPILE && strcmp(ev.tag, "0x10001000") == 0) {
            const cJSON *code = cJSON_GetObjectItem(ev.resp.result, "code");
            seen_dec = cJSON_IsString(code) && strstr(code->valuestring, "return") &&
                       strlen(code->valuestring) > 100000; /* big payload spans many recv()s */
        } else if (ev.kind == BR_REQ_DECOMPILE && strcmp(ev.tag, "0xdead") == 0) {
            seen_err = ev.resp.is_error && ev.resp.code == -32001;
        }
        bridge_event_free(&ev);
    }
    CHECK(seen_info && seen_list && seen_dec && seen_err);
    bridge_shutdown(&b);
    return failures;
}

/* The bridge closes a connection that stays silent for its idle timeout (1.2 s in this test). Without keepalive pings the
 * client is cut off; with them it stays connected and every ping is answered. */
static int run_keepalive(int port, int keepalive)
{
    BridgeClient b;
    BrEvent ev;
    int pings_ok = 0, disconnects = 0, other_errors = 0;
    uint64_t end;

    bridge_init(&b, "127.0.0.1", port);
    CHECK(bridge_wait(&b, &ev, BR_EV_CONNECTED));
    end = nb_now_ms() + 4000;
    while (nb_now_ms() < end) {
        if (keepalive) bridge_keepalive(&b, 300);
        if (bridge_poll(&b, &ev)) {
            if (ev.type == BR_EV_DISCONNECTED) disconnects++;
            if (ev.type == BR_EV_RESPONSE && ev.kind == BR_REQ_PING) {
                if (ev.resp.is_error) other_errors++;
                else pings_ok++;
            }
            bridge_event_free(&ev);
        }
        sleep_ms(5);
    }
    if (keepalive) {
        CHECK(disconnects == 0 && other_errors == 0);
        CHECK(pings_ok >= 8); /* 4 s at one ping per 300 ms */
        CHECK(bridge_request(&b, BR_REQ_INFO, "ping", NULL, "") > 0); /* still usable for real requests */
    } else {
        CHECK(disconnects >= 1 && pings_ok == 0);
    }
    bridge_shutdown(&b);
    return failures;
}

static int run_dead(int port)
{
    BridgeClient b;
    BrEvent ev;
    uint64_t end = nb_now_ms() + 800;
    int connected = 0;
    bridge_init(&b, "127.0.0.1", port);
    while (nb_now_ms() < end) {
        if (bridge_poll(&b, &ev)) {
            connected |= ev.type == BR_EV_CONNECTED;
            bridge_event_free(&ev);
        }
        sleep_ms(5);
    }
    CHECK(!connected);
    CHECK(b.last_err[0] != '\0' || b.conn.err[0] != '\0' || b.conn.state == NB_CONNECTING);
    bridge_shutdown(&b);

    /* Non-loopback hosts must be refused outright. */
    bridge_init(&b, "8.8.8.8", 9876);
    bridge_poll(&b, &ev);
    CHECK(b.conn.state == NB_ERROR && strstr(b.conn.err, "non-loopback"));
    bridge_shutdown(&b);
    return failures;
}

static int run_llm(int port, const char *full_scenario)
{
    int lms = strncmp(full_scenario, "lms-", 4) == 0; /* LM Studio / OpenAI-compatible server */
    const char *scenario = lms ? full_scenario + 4 : full_scenario;
    LlmConfig cfg;
    LlmClient *c;
    LlmEvent ev;
    int trunc = 0, tokens = 0, thinking = 0, tool_calls = 0, done = 0, errors = 0, fallback = 0;
    char text[512] = "", errmsg[256] = "";
    cJSON *args = NULL;
    uint64_t end;
    const McpTool *tool = mcp_tool_find(strcmp(scenario, "overflow") == 0 ? TOOL_OVERFLOW : TOOL_REFACTOR);

    llm_config_defaults(&cfg);
    if (lms) {
        llm_config_set_provider(&cfg, LLM_PROVIDER_LMSTUDIO);
        snprintf(cfg.api_key, sizeof cfg.api_key, "lm-studio");
        CHECK(strcmp(cfg.path, "/v1/chat/completions") == 0);
    }
    cfg.port = port;
    cfg.stall_timeout_ms = 5000;
    c = llm_create(&cfg);
    CHECK(llm_start(c, mcp_build_messages(tool, "FUN_1", "0x1", "int f(void){return 1;}\n", 4096, &trunc), tool) == 0);
    CHECK(llm_busy(c));
    CHECK(llm_start(c, cJSON_CreateArray(), tool) == -1); /* one run at a time */

    end = nb_now_ms() + DEADLINE_MS;
    while (llm_busy(c) && nb_now_ms() < end) {
        while (llm_poll(c, &ev)) {
            switch (ev.type) {
            case LLM_EV_TOKEN:
                tokens++;
                strncat(text, ev.text, sizeof text - strlen(text) - 1);
                break;
            case LLM_EV_THINKING: thinking++; break;
            case LLM_EV_TOOL_CALL:
                tool_calls++;
                fallback |= ev.from_fallback;
                cJSON_Delete(args);
                args = ev.args;
                ev.args = NULL;
                CHECK(strcmp(ev.tool_name, tool->name) == 0);
                break;
            case LLM_EV_DONE: done++; break;
            case LLM_EV_ERROR:
                errors++;
                snprintf(errmsg, sizeof errmsg, "%s", ev.text);
                break;
            }
            llm_event_free(&ev);
        }
        sleep_ms(2);
    }
    CHECK(!llm_busy(c));

    if (strcmp(scenario, "error") == 0) {
        CHECK(errors == 1 && done == 0 && strstr(errmsg, lms ? "model not loaded" : "not found"));
        CHECK(strstr(errmsg, lms ? "LM Studio" : "Ollama") != NULL);
    } else if (strcmp(scenario, "dead") == 0) {
        CHECK(errors == 1 && strstr(errmsg, "cannot reach") && strstr(errmsg, lms ? "LM Studio" : "Ollama"));
    } else {
        RefactorResult r;
        char err[128];
        CHECK(errors == 0 && done == 1);
        CHECK(tool_calls == 1);
        CHECK(analysis_parse_refactor(args, &r, err, sizeof err) == 0);
        CHECK(strstr(r.code, "checksum") != NULL);
        analysis_free_refactor(&r);
        if (strcmp(scenario, "text") == 0) {
            CHECK(fallback == 1);
        } else if (lms) {
            CHECK(!fallback);
            CHECK(tokens >= 2 && strstr(text, "Analysing") != NULL);
            CHECK(thinking >= 1);
        } else {
            CHECK(!fallback);
            CHECK(tokens >= 2 && strstr(text, "Analysing") != NULL);
            CHECK(thinking >= 1);
        }
    }
    cJSON_Delete(args);
    llm_destroy(c);
    return failures;
}

static int run_probe(int port, const char *kind)
{
    Probe p;
    LlmConfig cfg;
    uint64_t end = nb_now_ms() + DEADLINE_MS;
    int finished = 0;
    memset(&p, 0, sizeof p);
    p.conn.fd = -1;
    llm_config_defaults(&cfg);
    if (strncmp(kind, "lms", 3) == 0) {
        llm_config_set_provider(&cfg, LLM_PROVIDER_LMSTUDIO);
        snprintf(cfg.api_key, sizeof cfg.api_key, "lm-studio");
    }
    cfg.port = port;
    if (strncmp(kind, "bridge", 6) == 0) probe_start_bridge(&p, "127.0.0.1", port);
    else probe_start_models(&p, &cfg);
    while (!finished && nb_now_ms() < end) {
        finished = probe_poll(&p);
        sleep_ms(2);
    }
    CHECK(finished);
    CHECK(!probe_poll(&p)); /* reported once */
    if (strcmp(kind, "ollama") == 0) {
        CHECK(p.ok && p.nmodels == 2 && strcmp(p.models[0], "qwen3:8b") == 0 && strstr(p.message, "Ollama"));
    } else if (strcmp(kind, "lms") == 0) {
        CHECK(p.ok && p.nmodels == 2 && strcmp(p.models[1], "text-embedding-x") == 0 && strstr(p.message, "LM Studio"));
    } else if (strcmp(kind, "lms-401") == 0) {
        CHECK(!p.ok && strstr(p.message, "401") && strstr(p.message, "bad key"));
    } else if (strcmp(kind, "notmodels") == 0) {
        CHECK(!p.ok && strstr(p.message, "not a model list"));
    } else if (strcmp(kind, "bridge") == 0) {
        CHECK(p.ok && strstr(p.message, "Bridge reachable") && strstr(p.message, "no workspace"));
    } else if (strcmp(kind, "bridge-old") == 0) {
        CHECK(!p.ok && strstr(p.message, "error"));
    } else if (strcmp(kind, "dead") == 0) {
        CHECK(!p.ok && strstr(p.message, "cannot connect"));
    }
    probe_cancel(&p);
    return failures;
}

/* ---- the code map panel against the real bridge (a fake program behind it) and a fake model server ---- */

#include "mapview.h"

static void map_step(BridgeClient *b, MapView *mv)
{
    BrEvent ev;
    while (bridge_poll(b, &ev)) {
        if (ev.type == BR_EV_RESPONSE && ev.kind == BR_REQ_MAP) mv_on_response(mv, ev.tag, &ev.resp);
        if (ev.type == BR_EV_RESPONSE) bridge_event_free(&ev);
    }
    mv_poll(mv, nb_now_ms());
}

#define MAP_WAIT(cond, ms)                                                       \
    do {                                                                         \
        uint64_t t0_ = nb_now_ms();                                              \
        while (!(cond) && nb_now_ms() - t0_ < (uint64_t)(ms)) {                  \
            map_step(&b, &mv);                                                   \
            sleep_ms(5);                                                         \
        }                                                                        \
    } while (0)

static int map_row(const MapView *mv, const char *id)
{
    int i;
    for (i = 0; i < mv->nrows; i++)
        if (mv->rows[i].kind != MVK_MORE && strcmp(mv->rows[i].id, id) == 0) return i;
    return -1;
}

static int run_map(int port, int llm_port)
{
    BridgeClient b;
    MapView mv;
    LlmConfig llm;
    FILE *f;
    int i, row;
    char path[520];

    bridge_init(&b, "127.0.0.1", port);
    mv_init(&mv);
    mv_attach_bridge(&mv, &b);
    MAP_WAIT(bridge_is_connected(&b), 5000);
    CHECK(bridge_is_connected(&b));
    mv_set_active(&mv, 1);

    /* nothing saved yet: the panel waits for the user */
    MAP_WAIT(mv.state != MV_UNKNOWN, 5000);
    CHECK(mv.state == MV_IDLE && !mv.saved);

    /* build, and the tree loads itself */
    mv_build(&mv, 0);
    MAP_WAIT(mv.state == MV_READY && mv.nrows > 1, 20000);
    CHECK(mv.state == MV_READY && mv.functions == 7 && mv.classes == 5);
    CHECK(mv.nrows > 1 && strcmp(mv.rows[0].id, "d:.") == 0 && mv.rows[0].expanded);
    row = map_row(&mv, "d:com");
    CHECK(row >= 0);
    if (row >= 0) {
        int before = mv.nrows;
        mv_toggle(&mv, row);
        MAP_WAIT(mv.nrows > before, 5000);
        CHECK(mv.nrows > before && map_row(&mv, "d:com/acme") >= 0);
    }

    /* "show in map": the path comes from the bridge and the tree opens one folder at a time */
    mv_reveal_function(&mv, "0x2100");
    MAP_WAIT(!mv.reveal.active && mv.detail.valid && strcmp(mv.detail.row.addr, "0x2100") == 0, 10000);
    CHECK(mv.detail.valid && mv.detail.row.kind == MVK_FUNC && strcmp(mv.detail.row.name, "parse") == 0);
    CHECK(mv.detail.ncallers >= 1 && mv.detail.ncallees >= 1);
    row = map_row(&mv, mv.detail.row.id);
    CHECK(row >= 0 && mv.scroll_row == row);
    CHECK(row >= 0 && mv.rows[row].depth == 5);

    /* following a call: the callee is shown too */
    mv_reveal(&mv, mv.detail.callees[0].id);
    MAP_WAIT(!mv.reveal.active && strcmp(mv.detail.row.id, mv.detail.callees[0].id) == 0, 5000);

    /* search */
    snprintf(mv.search, sizeof mv.search, "pars");
    MAP_WAIT(mv.nhits > 0, 5000);
    CHECK(mv.nhits >= 1 && strcmp(mv.hits[0].name, "parse") == 0);
    mv.search[0] = '\0';
    map_step(&b, &mv);

    /* the estimate follows the options */
    mv.opts.scope = MV_SCOPE_ALL;
    mv.opts.kinds = MV_K_FUNCS;
    mv.opts.limit = 0;
    mv_opts_changed(&mv);
    MAP_WAIT(mv.plan.valid, 5000);
    CHECK(mv.plan.valid && mv.plan.symbols >= 4 && mv.plan.estimate_s > 0);
    mv.opts.scope = MV_SCOPE_APP;
    mv_opts_changed(&mv);
    MAP_WAIT(mv.plan.valid, 5000);
    CHECK(mv.plan.valid && mv.plan.symbols >= 4);

    /* write summaries with the fake model, using the same settings the Settings window holds */
    memset(&llm, 0, sizeof llm);
    snprintf(llm.host, sizeof llm.host, "127.0.0.1");
    llm.port = llm_port;
    snprintf(llm.path, sizeof llm.path, "/v1/chat/completions");
    snprintf(llm.model, sizeof llm.model, "fake-9b");
    mv.opts.kinds = MV_K_FUNCS;
    mv_opts_changed(&mv);
    mv_start_summaries(&mv, &llm);
    CHECK(mv.job.running);
    MAP_WAIT(!mv.job.running && strcmp(mv.job.state, "done") == 0, 30000);
    CHECK(strcmp(mv.job.state, "done") == 0 && mv.job.done >= 4 && mv.job.failed == 0);
    MAP_WAIT(mv.summaries > 0, 5000);
    CHECK(mv.summaries >= mv.job.done);

    /* what is on screen picks the new summaries up by itself */
    MAP_WAIT(mv.detail.valid && mv.detail.summary[0], 5000);
    CHECK(strstr(mv.detail.summary, "Does something useful") != NULL);

    /* the line above the code */
    mv_function_selected(&mv, "0x2100");
    MAP_WAIT(mv.code_in_map && mv.code_summary[0], 5000);
    CHECK(mv.code_in_map && strstr(mv.code_summary, "Does something useful"));
    mv_function_selected(&mv, "0x77777777");           /* not in the map: no line, and no error to show */
    map_step(&b, &mv);
    MAP_WAIT(!mv.code_in_map && mv.code_summary[0] == '\0', 2000);
    CHECK(!mv.code_in_map);

    /* save a summary as a note */
    mv_select(&mv, "s:com/acme/util/Net::parse@0x2100");
    MAP_WAIT(mv.detail.valid && strcmp(mv.detail.row.addr, "0x2100") == 0 && mv.detail.summary[0], 5000);
    mv.msg[0] = '\0';
    mv_pin(&mv);
    MAP_WAIT(strstr(mv.msg, "Saved") != NULL, 5000);
    CHECK(strstr(mv.msg, "Saved") != NULL);

    /* export hands back the page to open */
    mv_export(&mv);
    MAP_WAIT(mv.open_ready, 10000);
    CHECK(mv_take_open_path(&mv, path, sizeof path));
    f = fopen(path, "rb");
    CHECK(f != NULL && strlen(path) > 8 && strcmp(path + strlen(path) - 8, "map.html") == 0);
    if (f) fclose(f);

    /* a rerun has nothing left to write, and Stop is harmless */
    mv.opts.force = 0;
    mv_opts_changed(&mv);
    MAP_WAIT(mv.plan.valid, 5000);
    CHECK(mv.plan.valid && mv.plan.symbols == 0);
    mv_stop(&mv);
    map_step(&b, &mv);

    /* the bridge going away must not hang or crash the view */
    for (i = 0; i < 3; i++) map_step(&b, &mv);
    mv_free(&mv);
    bridge_shutdown(&b);
    return failures;
}

int main(int argc, char **argv)
{
    int rc;
    if (argc < 3) {
        fprintf(stderr, "usage: test_net bridge|dead|llm|probe|map PORT [scenario]\n");
        return 2;
    }
    nb_net_init();
    if (strcmp(argv[1], "bridge") == 0)
        rc = run_bridge(atoi(argv[2]));
    else if (strcmp(argv[1], "keepalive") == 0)
        rc = run_keepalive(atoi(argv[2]), argc > 3 && strcmp(argv[3], "off") != 0);
    else if (strcmp(argv[1], "dead") == 0)
        rc = run_dead(atoi(argv[2]));
    else if (strcmp(argv[1], "map") == 0)
        rc = run_map(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 0);
    else if (strcmp(argv[1], "probe") == 0)
        rc = run_probe(atoi(argv[2]), argc > 3 ? argv[3] : "ollama");
    else
        rc = run_llm(atoi(argv[2]), argc > 3 ? argv[3] : "tool");
    nb_net_shutdown();
    printf("%s %s: %s\n", argv[1], argc > 3 ? argv[3] : "", rc ? "FAILED" : "ok");
    return rc ? 1 : 0;
}
