/* Windows-only: runs real child processes through bridge_proc (launch, log capture, exit
 * detection, environment, kill). Usage: test_proc */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "bridge_proc.h"
#include "netio.h"

static int failures;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf = (char *)calloc(1, 8192);
    if (f) {
        fread(buf, 1, 8191, f);
        fclose(f);
    }
    return buf;
}

static int wait_exit(BridgeProc *p, unsigned ms)
{
    uint64_t end = nb_now_ms() + ms;
    while (nb_now_ms() < end) {
        bp_poll(p);
        if (p->state == BP_EXITED) return 1;
        Sleep(20);
    }
    return 0;
}

int main(void)
{
    BridgeProc p;
    char err[300] = "";
    char *log;
    const char *path = "jix_proc_test.log";

    memset(&p, 0, sizeof p);
    nb_net_init();

    /* output of both streams goes to the log; an env var reaches the child; exit code is reported */
    CHECK(bp_start(&p, "cmd.exe /c echo hello-from-child & echo oops 1>&2 & echo env=%JIX_TEST_ENV% & exit 3", ".", path,
                   "JIX_TEST_ENV", "xyz123", err, sizeof err) == 0);
    CHECK(p.state == BP_RUNNING || p.state == BP_IDLE);
    CHECK(wait_exit(&p, 8000));
    CHECK(p.exit_code == 3);
    CHECK(strstr(p.err, "code 3") != NULL && strstr(p.err, "env=xyz123") != NULL);
    log = slurp(path);
    CHECK(strstr(log, "hello-from-child") && strstr(log, "oops") && strstr(log, "env=xyz123"));
    free(log);

    /* a long-running child is reported running, then killed with its children */
    CHECK(bp_start(&p, "cmd.exe /c ping -n 40 127.0.0.1 > NUL", ".", path, NULL, NULL, err, sizeof err) == 0);
    Sleep(300);
    bp_poll(&p);
    CHECK(bp_running(&p) && p.state == BP_RUNNING);
    bp_stop(&p);
    CHECK(!bp_running(&p) && p.process == NULL && p.job == NULL);
    bp_stop(&p); /* idempotent */

    /* a missing executable fails cleanly with a message */
    CHECK(bp_start(&p, "definitely_not_a_real_program_xyz.exe --x", ".", path, NULL, NULL, err, sizeof err) == -1);
    CHECK(err[0] != '\0');
    CHECK(!bp_running(&p));

    /* an unwritable log location is reported, not ignored */
    CHECK(bp_start(&p, "cmd.exe /c exit 0", ".", "Z:\\no\\such\\dir\\x.log", NULL, NULL, err, sizeof err) == -1 && err[0]);

    remove(path);
    printf(failures ? "proc: %d FAILURES\n" : "proc: all passed\n", failures);
    return failures ? 1 : 0;
}
