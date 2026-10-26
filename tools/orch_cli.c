/* Runs the Reasoner -> Coder pipeline on a pseudocode file, without the UI.
 *   orch_cli FILE.c [--name FUN_x] [--addr 0x..] [--model ID] [--reasoner-timeout S]
 *                   [--coder-timeout S] [--no-reasoner] [--strict] [--reasoner-url U] [--coder-url U]
 * Prints the refactored code on stdout; diagnostics on stderr. Exit 0 ok, 3 degraded, 1 failure. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "orchestrator.h"

static void progress(OrchStage stage, double elapsed, void *user)
{
    (void)user;
    fprintf(stderr, "\r[%s] %.0fs elapsed...", stage == ORCH_STAGE_REASONER ? "reasoner" : "coder", elapsed);
}

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    long n;
    char *buf;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (char *)malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n) buf[n] = '\0';
    else {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    OrchConfig cfg;
    OrchResult res;
    const char *name = "FUN_unknown", *addr = "0x0", *file = NULL;
    char *code;
    int i, rc;

    orch_config_defaults(&cfg);
    cfg.on_progress = progress;
    for (i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--name") && v) name = argv[++i];
        else if (!strcmp(a, "--addr") && v) addr = argv[++i];
        else if (!strcmp(a, "--model") && v) snprintf(cfg.coder_model, sizeof cfg.coder_model, "%s", argv[++i]);
        else if (!strcmp(a, "--reasoner-url") && v) snprintf(cfg.reasoner_url, sizeof cfg.reasoner_url, "%s", argv[++i]);
        else if (!strcmp(a, "--coder-url") && v) snprintf(cfg.coder_url, sizeof cfg.coder_url, "%s", argv[++i]);
        else if (!strcmp(a, "--reasoner-timeout") && v) cfg.reasoner_timeout_s = atol(argv[++i]);
        else if (!strcmp(a, "--coder-timeout") && v) cfg.coder_timeout_s = atol(argv[++i]);
        else if (!strcmp(a, "--no-reasoner")) cfg.use_reasoner = 0;
        else if (!strcmp(a, "--strict")) cfg.fallback_without_reasoner = 0;
        else if (a[0] != '-' && !file) file = a;
        else {
            fprintf(stderr, "usage: orch_cli FILE [--name N] [--addr A] [--model ID] [--reasoner-timeout S]\n"
                            "                [--coder-timeout S] [--no-reasoner] [--strict] [--reasoner-url U] [--coder-url U]\n");
            return 2;
        }
    }
    if (!file || !(code = slurp(file))) {
        fprintf(stderr, "cannot read input file\n");
        return 2;
    }
    if (orch_global_init() != 0) return 1;
    rc = (int)orch_run(&cfg, name, addr, code, &res);
    fprintf(stderr, "\r\033[K");
    if (res.status == ORCH_OK || res.status == ORCH_DEGRADED) {
        if (res.status == ORCH_DEGRADED)
            fprintf(stderr, "WARNING: Reasoner stage failed (%s): %s\n         result is from the Coder alone.\n",
                    orch_status_name(res.reasoner_status), res.reasoner_error);
        fprintf(stderr, "reasoner %.1fs (%.4f tok/s) | coder %.1fs | %d renames%s%s\n", res.reasoner_secs,
                res.reasoner_tokens_per_s, res.coder_secs, res.refactor.n_renames, res.warnings[0] ? " | " : "",
                res.warnings);
        if (res.refactor.summary[0]) fprintf(stderr, "summary: %s\n", res.refactor.summary);
        puts(res.refactor.code);
        rc = res.status == ORCH_DEGRADED ? 3 : 0;
    } else {
        fprintf(stderr, "FAILED (%s): %s\n", orch_status_name(res.status), res.error);
        rc = 1;
    }
    orch_result_free(&res);
    orch_global_cleanup();
    free(code);
    return rc;
}
