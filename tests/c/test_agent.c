/* Drives the agent loop against a scripted fake model server (see run_c_tests.py).
 * Usage: test_agent <port> <ollama|lmstudio> <scenario>
 * The "bridge" side is simulated here: tool requests get canned replies, delivered one per loop turn. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"
#include "netio.h"

#ifdef _WIN32
#include <windows.h>
#define sleep_ms(ms) Sleep(ms)
#else
#include <unistd.h>
#define sleep_ms(ms) usleep((ms) * 1000)
#endif

static int failures;
#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            failures++;                                                                 \
        }                                                                               \
    } while (0)

typedef struct {
    char id[64];
    char method[40];
    char params[300];
} Queued;

typedef struct {
    char log[16384];
    char methods[16][40]; /* methods in the order they were requested */
    char params0[16][300];
    int exec_count, approvals, changed, finished;
    char reason[40];
    char changed_tool[40];
    Queued queue[16];
    int nq;
    char pending_approval[64];
    int deny;
    int cancel_after; /* scenario "cancel": cancel when this many requests were made */
    char think[4096]; /* reasoning text reported by the agent, all sources */
    int think_src[3]; /* pieces seen per source (model, reasoner, summary) */
} T;

static T t;

static void on_log(void *ud, const char *text)
{
    (void)ud;
    if (strlen(t.log) + strlen(text) + 1 < sizeof t.log) strcat(t.log, text);
}

static void on_thinking(void *ud, const char *text, int source)
{
    (void)ud;
    if (strlen(t.think) + strlen(text) + 1 < sizeof t.think) strcat(t.think, text);
    if (source >= 0 && source < 3) t.think_src[source]++;
}

static int on_exec(void *ud, const char *id, const char *method, cJSON *params)
{
    char *js = cJSON_PrintUnformatted(params);
    (void)ud;
    if (t.exec_count < 16) {
        snprintf(t.methods[t.exec_count], sizeof t.methods[0], "%s", method);
        snprintf(t.params0[t.exec_count], sizeof t.params0[0], "%s", js ? js : "");
    }
    t.exec_count++;
    if (t.nq < 16) {
        snprintf(t.queue[t.nq].id, sizeof t.queue[0].id, "%s", id);
        snprintf(t.queue[t.nq].method, sizeof t.queue[0].method, "%s", method);
        snprintf(t.queue[t.nq].params, sizeof t.queue[0].params, "%s", js ? js : "");
        t.nq++;
    }
    free(js);
    cJSON_Delete(params);
    return 0;
}

static void on_approve(void *ud, const char *id, const char *summary)
{
    (void)ud;
    (void)summary;
    t.approvals++;
    snprintf(t.pending_approval, sizeof t.pending_approval, "%s", id);
}

static void on_changed(void *ud, const AgentTool *tool, const cJSON *args, const cJSON *result)
{
    (void)ud;
    (void)args;
    CHECK(cJSON_IsObject(result)); /* the host gets the bridge's answer to refresh its views */
    t.changed++;
    snprintf(t.changed_tool, sizeof t.changed_tool, "%s", tool->name);
}

static void on_finished(void *ud, const char *reason)
{
    (void)ud;
    t.finished++;
    snprintf(t.reason, sizeof t.reason, "%s", reason);
}

static cJSON *canned(const char *method)
{
    if (!strcmp(method, "list_functions"))
        return cJSON_Parse("{\"total\":2,\"offset\":0,\"functions\":[{\"name\":\"FUN_1000\",\"address\":\"0x1000\",\"size\":40},"
                           "{\"name\":\"crypt_init\",\"address\":\"0x2000\",\"size\":80}]}");
    if (!strcmp(method, "decompile"))
        return cJSON_Parse("{\"name\":\"FUN_1000\",\"address\":\"0x1000\",\"signature\":\"int f(void)\","
                           "\"code\":\"int FUN_1000(void)\\n{\\n  return 0x5a4d;\\n}\\n\"}");
    if (!strcmp(method, "note_save"))
        return cJSON_Parse("{\"id\":\"fn:0x1000\",\"address\":\"0x1000\",\"name\":\"FUN_1000\",\"kind\":\"summary\",\"saved\":true}");
    if (!strcmp(method, "notes_list"))
        return cJSON_Parse("{\"total\":1,\"offset\":0,\"notes\":[{\"id\":\"fn:0x1000\",\"address\":\"0x1000\",\"name\":\"FUN_1000\","
                           "\"kind\":\"summary\",\"text\":\"Checks the MZ magic.\"}]}");
    if (!strcmp(method, "set_comment"))
        return cJSON_Parse("{\"address\":\"0x1000\",\"kind\":\"plate\",\"saved\":true,\"previous\":null,\"journal_id\":1}");
    if (!strcmp(method, "rename_function"))
        return cJSON_Parse("{\"address\":\"0x1000\",\"old_name\":\"FUN_1000\",\"new_name\":\"parse_header\"}");
    if (!strcmp(method, "program_info"))
        return cJSON_Parse("{\"name\":\"sample.dll\",\"format\":\"PE\",\"language\":\"x86\",\"compiler\":\"windows\","
                           "\"image_base\":\"0x10000000\",\"function_count\":2}");
    if (!strcmp(method, "function_refs"))
        return cJSON_Parse("{\"function\":\"a\",\"address\":\"0x1000\",\"direction\":\"callers\",\"total\":1,"
                           "\"functions\":[{\"name\":\"main\",\"address\":\"0x500\"}]}");
    if (!strcmp(method, "list_imports"))
        return cJSON_Parse("{\"total\":1,\"offset\":0,\"imports\":[{\"library\":\"KERNEL32.DLL\",\"name\":\"CreateFileW\"}]}");
    if (!strcmp(method, "list_exports"))
        return cJSON_Parse("{\"total\":1,\"offset\":0,\"exports\":[{\"name\":\"entry\",\"address\":\"0x1300\"}]}");
    if (!strcmp(method, "read_bytes"))
        return cJSON_Parse("{\"address\":\"0x1000\",\"block\":\".text\",\"length\":16,\"clipped\":false,\"rows\":[{\"address\":"
                           "\"0x1000\",\"hex\":\"4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00\",\"ascii\":\"MZ..............\"}]}");
    if (!strcmp(method, "analyze_function"))
        return cJSON_Parse("{\"name\":\"entry\",\"address\":\"0x1300\",\"signature\":\"void entry(void)\",\"size\":90,\"code\":"
                           "\"void entry(void)\\n{\\n  return;\\n}\\n\",\"total_lines\":4,\"end_line\":4,\"callers_total\":0,\"callers\":[],"
                           "\"callees_total\":1,\"callees\":[{\"name\":\"FUN_1000\",\"address\":\"0x1000\",\"external\":false}],"
                           "\"imports_total\":2,\"imports\":[\"CreateFileW\",\"CloseHandle\"],\"strings\":[]}");
    if (!strcmp(method, "tool_call")) /* the bridge's ready-made text for the analysis tools */
        return cJSON_Parse("{\"text\":\"3 library functions reachable from entry (searched 4 functions): network 1\\n[network]\\n"
                           "  recv (WS2_32.DLL)  depth 2  via entry -> FUN_1000\",\"edit\":false}");
    if (!strcmp(method, "xrefs_to"))
        return cJSON_Parse("{\"address\":\"0x1000\",\"total\":1,\"references\":[{\"from\":\"0x510\",\"type\":\"UNCONDITIONAL_CALL\","
                           "\"function\":\"main\",\"function_address\":\"0x500\"}]}");
    return cJSON_Parse("{}");
}

static int run(int port, int lms, const char *scenario, int rport)
{
    LlmConfig cfg;
    LlmClient *llm, *rllm = NULL;
    Agent *a;
    AgentHost host;
    uint64_t end;
    int cancelled_once = 0, second_run = 0, continued = 0;

    llm_config_defaults(&cfg);
    if (lms) {
        llm_config_set_provider(&cfg, LLM_PROVIDER_LMSTUDIO);
        snprintf(cfg.model, sizeof cfg.model, "test-model");
    }
    cfg.port = port;
    cfg.stall_timeout_ms = 8000;
    if (!strcmp(scenario, "compact")) cfg.num_ctx = 1024; /* the tool list alone fills 70% of this: forces summarising */
    llm = llm_create(&cfg);
    if (rport) {
        LlmConfig rc = cfg;
        rc.port = rport;
        snprintf(rc.model, sizeof rc.model, "reasoner-model");
        rllm = llm_create(&rc);
    }
    memset(&host, 0, sizeof host);
    host.log = on_log;
    host.thinking = on_thinking;
    host.exec = on_exec;
    host.approve = on_approve;
    host.changed = on_changed;
    host.finished = on_finished;
    a = agent_create(llm, &host);
    if (rllm) agent_set_reasoner(a, rllm);
    memset(&t, 0, sizeof t);
    t.deny = !strcmp(scenario, "deny");
    t.cancel_after = !strcmp(scenario, "cancel") ? 2 : 0;

    agent_set_auto_safe(a, !strncmp(scenario, "autosafe", 8));
    agent_set_options(a, !strcmp(scenario, "auto"), !strcmp(scenario, "loop") || !strcmp(scenario, "continue") ? 3 : 12);
    agent_set_context(a, "Open program: sample.dll");
    if (!strcmp(scenario, "compact")) {
        char big[1800] = "";
        while (strlen(big) < 1500) strcat(big, "Please look at the function and find the header parser. ");
        CHECK(agent_send(a, big) == 0);
    } else {
        CHECK(agent_send(a, "find and name the header parser") == 0);
    }
    CHECK(agent_state(a) == AG_MODEL);
    CHECK(agent_send(a, "second message while busy") == -1);

    end = nb_now_ms() + 15000;
    while (nb_now_ms() < end) {
        LlmEvent ev;
        int did = 0;
        while (llm_poll(llm, &ev)) {
            agent_on_llm_event(a, &ev);
            llm_event_free(&ev);
            did = 1;
        }
        while (rllm && llm_poll(rllm, &ev)) {
            agent_on_reasoner_event(a, &ev);
            llm_event_free(&ev);
            did = 1;
        }
        if (t.pending_approval[0]) { /* the "user" answers */
            char id[64];
            snprintf(id, sizeof id, "%s", t.pending_approval);
            t.pending_approval[0] = '\0';
            CHECK(agent_state(a) == AG_APPROVAL && strcmp(agent_pending_call(a), id) == 0);
            agent_approve(a, id, !t.deny);
            did = 1;
        }
        if (t.cancel_after && !cancelled_once && t.exec_count >= t.cancel_after) { /* cancel mid-tools */
            cancelled_once = 1;
            t.nq = 0; /* the in-flight bridge reply is lost / never delivered */
            agent_cancel(a);
            CHECK(agent_state(a) == AG_IDLE && !strcmp(t.reason, "cancelled"));
            t.finished = 0;
            CHECK(agent_send(a, "try again") == 0); /* the history must still be valid for the server */
            second_run = 1;
            continue;
        }
        if (t.nq > 0 && agent_state(a) == AG_TOOLS) { /* a bridge reply arrives */
            Queued q = t.queue[0];
            cJSON *r = canned(q.method);
            memmove(&t.queue[0], &t.queue[1], (size_t)(t.nq - 1) * sizeof t.queue[0]);
            t.nq--;
            if (!strcmp(scenario, "autosafe-named") && strstr(q.params, "only_if_unnamed")) /* the bridge: already has a name */
                agent_bridge_error(a, q.id, "needs approval: entry already has a name");
            else
                agent_bridge_result(a, q.id, r);
            cJSON_Delete(r);
            did = 1;
        }
        if (t.finished && !t.nq && !strcmp(scenario, "continue") && !continued) { /* hit the step limit: carry on */
            continued = 1;
            CHECK(strcmp(t.reason, "step limit") == 0 && agent_can_continue(a));
            t.finished = 0;
            CHECK(agent_continue(a) == 0);
            continue;
        }
        if (t.finished && !t.nq) break;
        if (!did) sleep_ms(2);
    }
    CHECK(t.finished == 1);
    CHECK(agent_state(a) == AG_IDLE && !llm_busy(llm));

    if (!strcmp(scenario, "flow") || !strcmp(scenario, "auto")) {
        CHECK(strcmp(t.reason, "done") == 0);
        CHECK(t.exec_count == 3);
        CHECK(!strcmp(t.methods[0], "list_functions") && !strcmp(t.methods[1], "decompile") && !strcmp(t.methods[2], "rename_function"));
        CHECK(strstr(t.params0[1], "\"function\":\"0x1000\"") != NULL && strstr(t.params0[0], "crypt") != NULL);
        CHECK(t.approvals == (!strcmp(scenario, "flow") ? 1 : 0));
        CHECK(t.changed == 1 && !strcmp(t.changed_tool, "rename_function"));
        CHECK(strstr(t.log, "Let me look.") && strstr(t.log, "Done: renamed."));
        CHECK(strstr(t.log, ">> list_functions") && strstr(t.log, ">> rename function 0x1000 to parse_header"));
        CHECK(strstr(t.log, "<< 2 of 2 functions"));
        CHECK(cJSON_GetArraySize(agent_messages(a)) == 8); /* system, user, assistant+2 tools, assistant+tool, assistant */
        CHECK(agent_steps(a) == 3);
    } else if (!strcmp(scenario, "deny")) {
        /* the denied rename never reaches the bridge; the second call in the same turn still runs */
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 1 && !strcmp(t.methods[0], "decompile") && t.approvals == 1 &&
              t.changed == 0);
        CHECK(strstr(t.log, "Understood"));
    } else if (!strcmp(scenario, "invalid") || !strcmp(scenario, "unknown")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 0 && t.approvals == 0 && t.changed == 0);
    } else if (!strcmp(scenario, "loop")) {
        CHECK(strcmp(t.reason, "step limit") == 0 && t.exec_count == 3 && agent_steps(a) == 3);
        CHECK(strstr(t.log, "stopped after 3 steps"));
    } else if (!strcmp(scenario, "textcall")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 1 && !strcmp(t.methods[0], "program_info"));
        CHECK(strstr(t.log, "It is a PE file."));
    } else if (!strcmp(scenario, "multi")) {
        CHECK(t.exec_count == 3 && !strcmp(t.methods[0], "function_refs") && !strcmp(t.methods[1], "function_refs") &&
              !strcmp(t.methods[2], "xrefs_to"));
        CHECK(strstr(t.params0[0], "callers") && strstr(t.params0[1], "callees"));
        CHECK(strstr(t.log, "All three done."));
    } else if (!strcmp(scenario, "runaway") || !strcmp(scenario, "runaway-think")) {
        /* the repeated paragraph is cut off, dropped from the history, and the run goes on */
        const cJSON *m;
        int nudges = 0;
        cJSON_ArrayForEach(m, agent_messages(a))
        {
            const cJSON *c = cJSON_GetObjectItemCaseSensitive(m, "content");
            if (cJSON_IsString(c) && strstr(c->valuestring, "[Jix] Your last reply was cut off")) nudges++;
            CHECK(!cJSON_IsString(c) || !strstr(c->valuestring, "Actually, let me search")); /* the junk is not in the history */
        }
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 1 && nudges == 1 && agent_steps(a) == 3);
        CHECK(strstr(t.log, "started repeating itself") != NULL && strstr(t.log, "keeps repeating") == NULL);
        CHECK(strstr(t.log, "Final answer after a nudge.") != NULL);
        CHECK(strlen(t.log) < 3000); /* it was stopped after a few repeats, not after thousands of characters */
    } else if (!strcmp(scenario, "truncated")) {
        /* the whole reply budget went on thinking: Jix says so, asks the model to be brief, and the run goes on */
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 1 && agent_steps(a) == 3);
        CHECK(strstr(t.log, "Max reply limit of") != NULL && strstr(t.log, "used its whole reply limit thinking") != NULL);
        CHECK(strstr(t.log, "Final answer after a nudge.") != NULL && t.think_src[AG_THINK_MODEL] >= 1);
    } else if (!strcmp(scenario, "truncated-text")) {
        /* a partly written answer is shown as it is, with a note: there is nothing to retry */
        CHECK(strcmp(t.reason, "done") == 0 && agent_steps(a) == 1 && t.exec_count == 0);
        CHECK(strstr(t.log, "This answer was cut o") != NULL && strstr(t.log, "stopped at the Max reply limit") != NULL);
    } else if (!strcmp(scenario, "runaway-forever")) {
        CHECK(strcmp(t.reason, "repeating") == 0 && t.exec_count == 0 && agent_steps(a) == 3);
        CHECK(strstr(t.log, "keeps repeating itself") != NULL);
        CHECK(agent_can_continue(a)); /* the history is still valid, so the user can try again or continue */
    } else if (!strcmp(scenario, "autosafe")) {
        /* comments and naming a FUN_ function go straight through, marked as automatic and restricted to unnamed functions */
        CHECK(strcmp(t.reason, "done") == 0 && t.approvals == 0 && t.exec_count == 4 && t.changed == 2);
        CHECK(!strcmp(t.methods[0], "set_comment") && !strcmp(t.methods[1], "rename_function") && !strcmp(t.methods[2], "note_save") &&
              !strcmp(t.methods[3], "notes_list"));
        CHECK(strstr(t.params0[0], "\"source\":\"agent-auto\"") && !strstr(t.params0[0], "only_if_unnamed"));
        CHECK(strstr(t.params0[1], "\"source\":\"agent-auto\"") && strstr(t.params0[1], "\"only_if_unnamed\":true"));
        CHECK(!strstr(t.params0[2], "source")); /* notes are not edits of the binary */
        CHECK(strstr(t.log, "(auto: undo is in the edit history)") != NULL && strstr(t.log, "Applied.") != NULL);
    } else if (!strcmp(scenario, "autosafe-named")) {
        /* a function that already has a name: the quiet attempt is refused, so the user is asked, then it runs as approved */
        CHECK(strcmp(t.reason, "done") == 0 && t.approvals == 1 && t.exec_count == 2 && t.changed == 1);
        CHECK(strstr(t.params0[0], "only_if_unnamed") && strstr(t.params0[0], "agent-auto"));
        CHECK(!strstr(t.params0[1], "only_if_unnamed") && strstr(t.params0[1], "\"source\":\"agent\""));
        CHECK(strstr(t.log, "asking you first") != NULL && strstr(t.log, "(waiting for your approval)") != NULL);
    } else if (!strcmp(scenario, "newtools")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 6);
        CHECK(!strcmp(t.methods[0], "list_imports") && !strcmp(t.methods[1], "read_bytes") && !strcmp(t.methods[2], "analyze_function") &&
              !strcmp(t.methods[3], "list_exports") && !strcmp(t.methods[4], "list_functions") && !strcmp(t.methods[5], "decompile"));
        CHECK(strstr(t.params0[0], "\"filter\":\"file\"") && strstr(t.params0[1], "\"length\":32"));
        CHECK(strstr(t.params0[4], "\"only_unnamed\":true") && strstr(t.params0[4], "\"min_size\":16")); /* "true" string accepted */
        CHECK(strstr(t.params0[5], "\"start_line\":3") && strstr(t.params0[5], "\"max_lines\":2"));
        CHECK(strstr(t.log, "Triage done.") != NULL);
    } else if (!strcmp(scenario, "analysis")) {
        /* five whole-program tools: all run through tool_call; the two edits ask first and are marked as the AI's */
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 5 && t.approvals == 2 && t.changed == 2);
        for (int k = 0; k < 5; k++) CHECK(!strcmp(t.methods[k], "tool_call"));
        CHECK(strstr(t.params0[0], "\"tool\":\"reachable_imports\"") && strstr(t.params0[0], "\"category\":\"network\""));
        CHECK(strstr(t.params0[1], "\"tool\":\"get_pe_info\"") && !strstr(t.params0[1], "\"source\""));
        CHECK(strstr(t.params0[2], "\"tool\":\"find_call_paths\"") && strstr(t.params0[2], "\"target\":\"CreateFileW\""));
        CHECK(strstr(t.params0[3], "\"tool\":\"set_function_signature\"") && strstr(t.params0[3], "\"source\":\"agent\"") &&
              !strstr(t.params0[3], "agent-auto")); /* signatures are never applied quietly */
        CHECK(strstr(t.params0[4], "\"tool\":\"create_struct\"") && strstr(t.params0[4], "\"source\":\"agent\""));
        CHECK(!strcmp(t.changed_tool, "create_struct"));
        CHECK(strstr(t.log, "(waiting for your approval)") != NULL && strstr(t.log, "Analysis finished.") != NULL);
    } else if (!strcmp(scenario, "repeat")) {
        /* the first call runs; the next identical ones are answered locally, then the run is stopped */
        CHECK(strcmp(t.reason, "repeated calls") == 0 && t.exec_count == 1 && agent_steps(a) == 5);
        CHECK(strstr(t.log, "(repeat: skipped)") != NULL && strstr(t.log, "keeps repeating") != NULL);
        CHECK(agent_can_continue(a)); /* every call has its result: the history is still valid */
    } else if (!strcmp(scenario, "continue")) {
        CHECK(continued && strcmp(t.reason, "step limit") == 0 && t.exec_count == 6 && agent_steps(a) == 3);
        CHECK(strstr(t.log, "(continuing)") != NULL && agent_can_continue(a));
    } else if (!strcmp(scenario, "think")) {
        const cJSON *last = cJSON_GetArrayItem(agent_messages(a), cJSON_GetArraySize(agent_messages(a)) - 1);
        const cJSON *content = cJSON_GetObjectItemCaseSensitive(last, "content");
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 1);
        CHECK(strstr(t.think, "Plan: check the program info") && strstr(t.think, "inline thoughts"));
        CHECK(strstr(t.log, "Result: Done thinking.") && !strstr(t.log, "inline thoughts") && !strstr(t.log, "think>"));
        CHECK(cJSON_IsString(content) && !strcmp(content->valuestring, "Result: Done thinking.")); /* no reasoning in the history */
        CHECK(t.think_src[AG_THINK_MODEL] >= 2 && t.think_src[AG_THINK_REASONER] == 0);
    } else if (!strcmp(scenario, "compact")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 5 && agent_compactions(a) >= 1);
        CHECK(strstr(t.log, "summarised") != NULL && strstr(t.log, "All done.") != NULL);
        CHECK(t.think_src[AG_THINK_SUMMARY] >= 1); /* the summary writer's reasoning is reported too */
    } else if (!strcmp(scenario, "reasoner")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 2 && !strcmp(t.methods[0], "decompile") &&
              !strcmp(t.methods[1], "rename_function") && t.approvals == 1 && t.changed == 1);
        CHECK(strstr(t.log, ">> ask the reasoner: What does 0x1000 do") && strstr(t.log, "the reasoner says:") &&
              strstr(t.log, "It parses the MZ header") && strstr(t.log, "Renamed after consulting."));
        CHECK(strstr(t.think, "Reasoning about the MZ magic") && t.think_src[AG_THINK_REASONER] >= 1);
    } else if (!strcmp(scenario, "reasoner-down")) {
        CHECK(strcmp(t.reason, "done") == 0 && t.exec_count == 2); /* the run goes on without the reasoner */
        CHECK(strstr(t.log, "! reasoner:") != NULL && strstr(t.log, "Renamed after consulting.") != NULL);
    } else if (!strcmp(scenario, "cancel")) {
        CHECK(cancelled_once && second_run && strcmp(t.reason, "done") == 0 && strstr(t.log, "Recovered."));
    }
    agent_destroy(a);
    llm_destroy(rllm);
    llm_destroy(llm);
    return failures;
}

int main(int argc, char **argv)
{
    int rc;
    if (argc < 4) {
        fprintf(stderr, "usage: test_agent PORT ollama|lmstudio SCENARIO\n");
        return 2;
    }
    nb_net_init();
    rc = run(atoi(argv[1]), strcmp(argv[2], "ollama") != 0, argv[3], argc > 4 ? atoi(argv[4]) : 0);
    nb_net_shutdown();
    printf("agent %s %s: %s\n", argv[2], argv[3], rc ? "FAILED" : "ok");
    return rc ? 1 : 0;
}
