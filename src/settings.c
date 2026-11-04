#include "settings.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "netio.h"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

/* ---- keeping the API key off the disk in the clear ----
 * On Windows the key is sealed with DPAPI (CryptProtectData): only the same Windows user on the same machine can open it, so a copy
 * of settings.json taken elsewhere, or read by another account, does not contain the key. Elsewhere there is no such facility and the
 * key is stored as before. Old files with a plain "api_key" are still read, and rewritten sealed the next time settings are saved. */

#ifdef _WIN32
static void to_hex(const unsigned char *b, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = '\0';
}

static int hex_val(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}
#endif

/* Returns a malloc'd hex string of the sealed key, or NULL when sealing is not available. */
static char *secret_protect(const char *plain)
{
#ifdef _WIN32
    DATA_BLOB in, out;
    char *hex;
    in.pbData = (BYTE *)plain;
    in.cbData = (DWORD)strlen(plain);
    if (!CryptProtectData(&in, L"Jix API key", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) return NULL;
    hex = (char *)malloc((size_t)out.cbData * 2 + 1);
    if (hex) to_hex(out.pbData, out.cbData, hex);
    LocalFree(out.pbData);
    return hex;
#else
    (void)plain;
    return NULL;
#endif
}

/* 0 and `dst` filled on success; -1 when it cannot be opened (another user, another machine, damaged, or no DPAPI here). */
static int secret_unprotect(const char *hex, char *dst, size_t n)
{
#ifdef _WIN32
    size_t len = strlen(hex), i;
    DATA_BLOB in, out;
    int ok;
    if (len == 0 || len % 2 != 0 || len > 8192) return -1;
    in.cbData = (DWORD)(len / 2);
    in.pbData = (BYTE *)malloc(in.cbData);
    if (!in.pbData) return -1;
    for (i = 0; i < in.cbData; i++) {
        int hi = hex_val(hex[2 * i]), lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(in.pbData);
            return -1;
        }
        in.pbData[i] = (BYTE)(hi * 16 + lo);
    }
    ok = CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out);
    free(in.pbData);
    if (!ok) return -1;
    if (out.cbData >= n) {
        LocalFree(out.pbData);
        return -1;
    }
    memcpy(dst, out.pbData, out.cbData);
    dst[out.cbData] = '\0';
    LocalFree(out.pbData);
    return 0;
#else
    (void)hex;
    (void)dst;
    (void)n;
    return -1;
#endif
}

void settings_defaults(Settings *s)
{
    memset(s, 0, sizeof *s);
    snprintf(s->bridge_host, sizeof s->bridge_host, "127.0.0.1");
    s->bridge_port = 9876;
    s->bridge_autostart = 1;
    llm_config_defaults(&s->llm);
    s->zoom_pct = 100;
    s->line_numbers = 1;
    s->highlight = 1;
    s->animations = 1;
    s->agent_max_steps = 25;
    s->agent_compact = 1;
    s->agent_auto_safe = 1;
    s->builtin_autostart = 1;
    s->llama_gpu_layers = 99;
    s->llama_parallel = 1;
}

static void get_str(const cJSON *o, const char *key, char *dst, size_t n)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsString(v) && v->valuestring && strlen(v->valuestring) < n) snprintf(dst, n, "%s", v->valuestring);
}

static void get_int(const cJSON *o, const char *key, int *dst, int lo, int hi)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsNumber(v) && v->valuedouble >= lo && v->valuedouble <= hi) *dst = (int)v->valuedouble;
}

int settings_load(Settings *s, const char *file)
{
    FILE *f = fopen(file, "rb");
    char *buf;
    long len;
    cJSON *root;
    const cJSON *bridge, *llm, *tools, *t;
    settings_defaults(s);
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len < 0 || len > (1 << 20) || !(buf = (char *)malloc((size_t)len + 1))) {
        fclose(f);
        return -1;
    }
    len = (long)fread(buf, 1, (size_t)len, f);
    fclose(f);
    buf[len] = '\0';
    root = cJSON_Parse(buf);
    free(buf);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return -1;
    }

    bridge = cJSON_GetObjectItemCaseSensitive(root, "bridge");
    get_str(bridge, "host", s->bridge_host, sizeof s->bridge_host);
    get_int(bridge, "port", &s->bridge_port, 1, 65535);
    get_int(bridge, "autostart", &s->bridge_autostart, 0, 1);
    get_str(bridge, "ghidra_dir", s->ghidra_dir, sizeof s->ghidra_dir);
    get_str(bridge, "python", s->python_cmd, sizeof s->python_cmd);
    get_str(bridge, "bridge_dir", s->bridge_dir, sizeof s->bridge_dir);
    get_str(bridge, "java_home", s->java_home, sizeof s->java_home);
    {
        const cJSON *bi = cJSON_GetObjectItemCaseSensitive(root, "builtin");
        get_int(bi, "autostart", &s->builtin_autostart, 0, 1);
        get_str(bi, "server", s->llama_server, sizeof s->llama_server);
        get_str(bi, "model", s->model_path, sizeof s->model_path);
        get_int(bi, "gpu_layers", &s->llama_gpu_layers, 0, 999);
        get_int(bi, "parallel", &s->llama_parallel, 1, 16);
        get_str(bi, "extra", s->llama_extra, sizeof s->llama_extra);
    }
    {
        const cJSON *session = cJSON_GetObjectItemCaseSensitive(root, "session");
        get_str(session, "last_root", s->last_root, sizeof s->last_root);
        get_str(session, "last_program", s->last_program, sizeof s->last_program);
    }

    llm = cJSON_GetObjectItemCaseSensitive(root, "llm");
    {
        int provider = (int)s->llm.provider;
        get_int(llm, "provider", &provider, 0, LLM_PROVIDER_COUNT - 1);
        s->llm.provider = (LlmProvider)provider;
        snprintf(s->llm.path, sizeof s->llm.path, "%s", llm_provider_default_path(s->llm.provider));
        s->llm.port = llm_provider_default_port(s->llm.provider);
    }
    get_str(llm, "host", s->llm.host, sizeof s->llm.host);
    get_int(llm, "port", &s->llm.port, 1, 65535);
    get_str(llm, "path", s->llm.path, sizeof s->llm.path);
    get_str(llm, "api_key", s->llm.api_key, sizeof s->llm.api_key); /* older files, or a platform without DPAPI */
    {
        const cJSON *sealed = cJSON_GetObjectItemCaseSensitive(llm, "api_key_dpapi");
        char key[sizeof s->llm.api_key];
        if (cJSON_IsString(sealed) && sealed->valuestring && secret_unprotect(sealed->valuestring, key, sizeof key) == 0)
            snprintf(s->llm.api_key, sizeof s->llm.api_key, "%s", key);
    }
    get_str(llm, "model", s->llm.model, sizeof s->llm.model);
    get_int(llm, "num_ctx", &s->llm.num_ctx, 1024, 1 << 20);
    get_int(llm, "max_tokens", &s->llm.max_tokens, 0, 1 << 20);
    get_int(llm, "think", &s->llm.think, -1, 1);
    {
        const cJSON *temp = cJSON_GetObjectItemCaseSensitive(llm, "temperature");
        if (cJSON_IsNumber(temp) && temp->valuedouble >= 0 && temp->valuedouble <= 2) s->llm.temperature = temp->valuedouble;
    }

    {
        const cJSON *ui = cJSON_GetObjectItemCaseSensitive(root, "ui");
        get_int(ui, "zoom_pct", &s->zoom_pct, ZOOM_MIN, ZOOM_MAX);
        get_int(ui, "line_numbers", &s->line_numbers, 0, 1);
        get_int(ui, "highlight", &s->highlight, 0, 1);
        get_int(ui, "animations", &s->animations, 0, 1);
    }

    {
        const cJSON *ag = cJSON_GetObjectItemCaseSensitive(root, "agent");
        get_int(ag, "mode", &s->agent_mode, 0, 1);
        get_int(ag, "auto_approve", &s->agent_auto_approve, 0, 1);
        get_int(ag, "max_steps", &s->agent_max_steps, 1, 50);
        get_int(ag, "compact", &s->agent_compact, 0, 1);
        get_int(ag, "auto_safe", &s->agent_auto_safe, 0, 1);
        get_str(ag, "reasoner_model", s->reasoner_model, sizeof s->reasoner_model);
    }
    tools = cJSON_GetObjectItemCaseSensitive(root, "tools");
    {
        int n = 0;
        cJSON_ArrayForEach(t, tools)
        {
            if (n >= SETTINGS_TOOLS_MAX) break;
            get_str(t, "name", s->tools[n].name, sizeof s->tools[n].name);
            get_str(t, "cmd", s->tools[n].cmd, sizeof s->tools[n].cmd);
            n++;
        }
    }
    cJSON_Delete(root);
    return 0;
}

int settings_save(const Settings *s, const char *file)
{
    cJSON *root = cJSON_CreateObject(), *bridge = cJSON_AddObjectToObject(root, "bridge"),
          *llm = cJSON_AddObjectToObject(root, "llm"), *ui = cJSON_AddObjectToObject(root, "ui"),
          *tools = cJSON_AddArrayToObject(root, "tools");
    char *text;
    FILE *f;
    int i, ok;

    cJSON_AddStringToObject(bridge, "host", s->bridge_host);
    cJSON_AddNumberToObject(bridge, "port", s->bridge_port);
    cJSON_AddNumberToObject(bridge, "autostart", s->bridge_autostart);
    cJSON_AddStringToObject(bridge, "ghidra_dir", s->ghidra_dir);
    cJSON_AddStringToObject(bridge, "python", s->python_cmd);
    cJSON_AddStringToObject(bridge, "bridge_dir", s->bridge_dir);
    cJSON_AddStringToObject(bridge, "java_home", s->java_home);
    {
        cJSON *bi = cJSON_AddObjectToObject(root, "builtin");
        cJSON_AddNumberToObject(bi, "autostart", s->builtin_autostart);
        cJSON_AddStringToObject(bi, "server", s->llama_server);
        cJSON_AddStringToObject(bi, "model", s->model_path);
        cJSON_AddNumberToObject(bi, "gpu_layers", s->llama_gpu_layers);
        cJSON_AddNumberToObject(bi, "parallel", s->llama_parallel);
        cJSON_AddStringToObject(bi, "extra", s->llama_extra);
    }
    cJSON_AddStringToObject(cJSON_AddObjectToObject(root, "session"), "last_root", s->last_root);
    cJSON_AddStringToObject(cJSON_GetObjectItemCaseSensitive(root, "session"), "last_program", s->last_program);
    cJSON_AddNumberToObject(llm, "provider", s->llm.provider);
    cJSON_AddStringToObject(llm, "host", s->llm.host);
    cJSON_AddNumberToObject(llm, "port", s->llm.port);
    cJSON_AddStringToObject(llm, "path", s->llm.path);
    {
        char *sealed = s->llm.api_key[0] ? secret_protect(s->llm.api_key) : NULL;
        if (sealed) { /* sealed: the plain key is not written at all */
            cJSON_AddStringToObject(llm, "api_key_dpapi", sealed);
            free(sealed);
        } else {
            cJSON_AddStringToObject(llm, "api_key", s->llm.api_key);
        }
    }
    cJSON_AddStringToObject(llm, "model", s->llm.model);
    cJSON_AddNumberToObject(llm, "num_ctx", s->llm.num_ctx);
    cJSON_AddNumberToObject(llm, "max_tokens", s->llm.max_tokens);
    cJSON_AddNumberToObject(llm, "temperature", s->llm.temperature);
    cJSON_AddNumberToObject(llm, "think", s->llm.think);
    cJSON_AddNumberToObject(ui, "zoom_pct", s->zoom_pct);
    cJSON_AddNumberToObject(ui, "line_numbers", s->line_numbers);
    cJSON_AddNumberToObject(ui, "highlight", s->highlight);
    cJSON_AddNumberToObject(ui, "animations", s->animations);
    {
        cJSON *ag = cJSON_AddObjectToObject(root, "agent");
        cJSON_AddNumberToObject(ag, "mode", s->agent_mode);
        cJSON_AddNumberToObject(ag, "auto_approve", s->agent_auto_approve);
        cJSON_AddNumberToObject(ag, "max_steps", s->agent_max_steps);
        cJSON_AddNumberToObject(ag, "compact", s->agent_compact);
        cJSON_AddNumberToObject(ag, "auto_safe", s->agent_auto_safe);
        cJSON_AddStringToObject(ag, "reasoner_model", s->reasoner_model);
    }
    for (i = 0; i < SETTINGS_TOOLS_MAX; i++) {
        cJSON *t;
        if (!s->tools[i].name[0] && !s->tools[i].cmd[0]) continue;
        t = cJSON_CreateObject();
        cJSON_AddStringToObject(t, "name", s->tools[i].name);
        cJSON_AddStringToObject(t, "cmd", s->tools[i].cmd);
        cJSON_AddItemToArray(tools, t);
    }
    text = cJSON_Print(root);
    cJSON_Delete(root);
    if (!text) return -1;
    f = fopen(file, "wb");
    if (!f) {
        free(text);
        return -1;
    }
    ok = fputs(text, f) >= 0;
    ok &= fclose(f) == 0;
    free(text);
    return ok ? 0 : -1;
}

static int bad(char *err, size_t n, const char *fmt, const char *what)
{
    snprintf(err, n, fmt, what);
    return -1;
}

int settings_validate(const Settings *s, char *err, size_t n)
{
    if (!s->bridge_host[0]) return bad(err, n, "%s", "Bridge host is empty.");
    if (!nb_host_is_loopback(s->bridge_host))
        return bad(err, n, "Bridge host '%s' is not loopback: decompiled code must stay on this machine.", s->bridge_host);
    if (s->bridge_port < 1 || s->bridge_port > 65535) return bad(err, n, "%s", "Bridge port must be 1-65535.");
    if (!s->llm.host[0]) return bad(err, n, "%s", "Model server host is empty.");
    if (!nb_host_is_loopback(s->llm.host))
        return bad(err, n, "Model server host '%s' is not loopback: prompts contain decompiled code and must stay local.",
                   s->llm.host);
    if (s->llm.port < 1 || s->llm.port > 65535) return bad(err, n, "%s", "Model server port must be 1-65535.");
    if (s->llm.path[0] != '/') return bad(err, n, "%s", "Request path must start with '/'.");
    if (strpbrk(s->llm.path, " \r\n")) return bad(err, n, "%s", "Request path must not contain spaces or line breaks.");
    if (strpbrk(s->llama_server, "\r\n\"") || strpbrk(s->model_path, "\r\n\"") || strpbrk(s->llama_extra, "\r\n") || strpbrk(s->java_home, "\r\n\""))
        return bad(err, n, "%s", "Built-in model paths and arguments must not contain quotes or line breaks.");
    if (strpbrk(s->llm.api_key, "\r\n")) return bad(err, n, "%s", "API key must not contain line breaks.");
    if (!s->llm.model[0]) return bad(err, n, "%s", "Model name is empty.");
    if (strpbrk(s->reasoner_model, "\r\n")) return bad(err, n, "%s", "Reasoner model name must not contain line breaks.");
    if (s->llm.num_ctx < 1024) return bad(err, n, "%s", "Context size must be at least 1024 tokens.");
    if (s->llm.max_tokens != 0 && s->llm.max_tokens < 256)
        return bad(err, n, "%s", "Max reply tokens must be 0 (no limit) or at least 256.");
    n = n ? n : 1;
    err[0] = '\0';
    return 0;
}

static int put(char *out, size_t n, size_t *len, const char *s, size_t sl)
{
    if (*len + sl + 1 > n) return -1;
    memcpy(out + *len, s, sl);
    *len += sl;
    out[*len] = '\0';
    return 0;
}

static int put_value(char *out, size_t n, size_t *len, const char *v)
{
    int q = strpbrk(v, " \t") != NULL;
    if (q && put(out, n, len, "\"", 1) < 0) return -1;
    /* a quote inside the value would break out of the quoting: refuse it rather than escape badly */
    if (strchr(v, '"')) return -1;
    if (put(out, n, len, v, strlen(v)) < 0) return -1;
    if (q && put(out, n, len, "\"", 1) < 0) return -1;
    return 0;
}

int expand_tool_command(const char *tmpl, const char *file, const char *code, const char *func, const char *addr,
                        char *out, size_t n)
{
    size_t len = 0;
    if (n == 0) return -1;
    out[0] = '\0';
    while (*tmpl) {
        if (*tmpl == '{') {
            const char *end = strchr(tmpl, '}');
            size_t tl = end ? (size_t)(end - tmpl) + 1 : 0;
            const char *val = NULL;
            if (tl == 6 && !strncmp(tmpl, "{file}", 6)) val = file;
            else if (tl == 6 && !strncmp(tmpl, "{code}", 6)) val = code;
            else if (tl == 6 && !strncmp(tmpl, "{func}", 6)) val = func;
            else if (tl == 6 && !strncmp(tmpl, "{addr}", 6)) val = addr;
            if (val) {
                if (put_value(out, n, &len, val ? val : "") < 0) return -1;
                tmpl += tl;
                continue;
            }
        }
        if (put(out, n, &len, tmpl, 1) < 0) return -1;
        tmpl++;
    }
    return 0;
}
