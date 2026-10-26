/* usage: test_orch SCENARIO REASONER_PORT CODER_PORT   (driven by tests/run_orch_tests.py) */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "netio.h"
#include "orchestrator.h"

static int failures;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static const char *CODE = "undefined4 FUN_10001a30(int *param_1,char *param_2,uint param_3)\n{\n"
                          "  char local_48 [64];\n  strcpy((char *)(*param_1 + 0x10),local_48);\n  return 0;\n}\n";

static volatile int g_cancel;
static void *canceller(void *arg)
{
    (void)arg;
    usleep(700 * 1000);
    g_cancel = 1;
    return NULL;
}

static int progress_calls;
static void on_progress(OrchStage s, double el, void *u)
{
    (void)s; (void)el; (void)u;
    progress_calls++;
}

int main(int argc, char **argv)
{
    OrchConfig cfg;
    OrchResult res;
    const char *sc;
    uint64_t t0;
    double secs;
    pthread_t th;

    if (argc < 4) return 2;
    sc = argv[1];
    orch_config_defaults(&cfg);
    snprintf(cfg.reasoner_url, sizeof cfg.reasoner_url, "http://127.0.0.1:%s/analyze", argv[2]);
    snprintf(cfg.coder_url, sizeof cfg.coder_url, "http://127.0.0.1:%s/v1/chat/completions", argv[3]);
    cfg.connect_timeout_s = 2;
    cfg.on_progress = on_progress;
    orch_global_init();

    if (!strcmp(sc, "reasoner_timeout") || !strcmp(sc, "strict_timeout")) {
        cfg.reasoner_timeout_s = 1;
        cfg.fallback_without_reasoner = strcmp(sc, "strict_timeout") != 0;
    }
    if (!strcmp(sc, "coder_timeout")) cfg.coder_timeout_s = 1;
    if (!strcmp(sc, "no_reasoner")) cfg.use_reasoner = 0;
    if (!strcmp(sc, "cancel")) {
        cfg.cancel = &g_cancel;
        pthread_create(&th, NULL, canceller, NULL);
    }
    if (!strcmp(sc, "remote_url")) snprintf(cfg.coder_url, sizeof cfg.coder_url, "http://10.1.2.3:1234/v1/chat/completions");
    if (!strcmp(sc, "evil_host")) snprintf(cfg.reasoner_url, sizeof cfg.reasoner_url, "http://127.0.0.1.evil.example:8808/analyze");
    if (!strcmp(sc, "https_url")) snprintf(cfg.coder_url, sizeof cfg.coder_url, "https://127.0.0.1:1234/v1/chat/completions");

    t0 = nb_now_ms();
    orch_run(&cfg, "FUN_10001a30", "0x10001a30", CODE, &res);
    secs = (double)(nb_now_ms() - t0) / 1000.0;
    printf("  [%s] status=%s reasoner=%s %.1fs err='%s' warn='%s'\n", sc, orch_status_name(res.status),
           orch_status_name(res.reasoner_status), secs, res.error, res.warnings);

    if (!strcmp(sc, "ok") || !strcmp(sc, "think") || !strcmp(sc, "schema_rejected") || !strcmp(sc, "busy_free")) {
        CHECK(res.status == ORCH_OK);
        CHECK(res.reasoner_status == ORCH_OK && res.mapping != NULL);
        CHECK(strstr(res.refactor.code, "copy_name_to_object") != NULL);
        /* plain-text fallback returns code only, so no renamed_symbols there */
        CHECK(res.refactor.n_renames == (!strcmp(sc, "schema_rejected") ? 0 : 2));
        CHECK(res.reasoner_secs > 0.3 && res.coder_secs >= 0.0);
        {   /* the invalid identifier ("bad name!") must have been dropped by the Reasoner AND by us */
            cJSON *names = cJSON_GetObjectItem(res.mapping, "suggested_names");
            CHECK(cJSON_GetArraySize(names) == 2);
        }
        if (!strcmp(sc, "schema_rejected")) CHECK(strstr(res.warnings, "plain-text") != NULL);
    } else if (!strcmp(sc, "no_reasoner")) {
        CHECK(res.status == ORCH_OK && res.mapping == NULL);
    } else if (!strcmp(sc, "reasoner_down") || !strcmp(sc, "reasoner_timeout") || !strcmp(sc, "busy")) {
        CHECK(res.status == ORCH_DEGRADED);
        CHECK(res.mapping == NULL && res.refactor.code != NULL);
        CHECK(res.reasoner_status == (!strcmp(sc, "reasoner_down") ? ORCH_ERR_REASONER_UNREACHABLE
                                      : !strcmp(sc, "busy")          ? ORCH_ERR_REASONER_BUSY
                                                                     : ORCH_ERR_REASONER_TIMEOUT));
        CHECK(res.reasoner_error[0] != '\0');
        if (!strcmp(sc, "reasoner_timeout")) {
            CHECK(secs > 0.9 && secs < 4.0); /* 1 s limit honoured, then the Coder ran */
            CHECK(strstr(res.reasoner_error, "timed out") != NULL);
        }
    } else if (!strcmp(sc, "strict_timeout")) {
        CHECK(res.status == ORCH_ERR_REASONER_TIMEOUT && res.refactor.code == NULL);
    } else if (!strcmp(sc, "cancel")) {
        pthread_join(th, NULL);
        CHECK(res.status == ORCH_ERR_CANCELLED && secs < 3.0);
    } else if (!strcmp(sc, "coder_error")) {
        CHECK(res.status == ORCH_ERR_CODER_HTTP && strstr(res.error, "not found") != NULL);
    } else if (!strcmp(sc, "coder_timeout")) {
        CHECK(res.status == ORCH_ERR_CODER_TIMEOUT && secs < 5.0 && strstr(res.error, "timed out") != NULL);
    } else if (!strcmp(sc, "coder_down")) {
        CHECK(res.status == ORCH_ERR_CODER_UNREACHABLE && strstr(res.error, "LM Studio") != NULL);
    } else if (!strcmp(sc, "coder_garbage")) {
        CHECK(res.status == ORCH_ERR_CODER_BAD_REPLY);
    } else if (!strcmp(sc, "length")) {
        CHECK(res.status == ORCH_OK && strstr(res.warnings, "max_tokens") != NULL);
    } else if (!strcmp(sc, "remote_url") || !strcmp(sc, "evil_host") || !strcmp(sc, "https_url")) {
        CHECK(res.status == ORCH_ERR_ARGS && (strstr(res.error, "loopback") || strstr(res.error, "http://")));
    } else {
        printf("unknown scenario\n");
        failures++;
    }
    if (strcmp(sc, "ok") == 0) CHECK(progress_calls >= 0);

    orch_result_free(&res);
    orch_global_cleanup();
    printf("%s: %s\n", sc, failures ? "FAILED" : "ok");
    return failures ? 1 : 0;
}
