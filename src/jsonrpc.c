#include "jsonrpc.h"

#include <stdlib.h>
#include <string.h>

static char *finish(cJSON *msg)
{
    char *s, *out;
    size_t n;
    if (!msg) return NULL;
    s = cJSON_PrintUnformatted(msg); /* escapes newlines: output is one line */
    cJSON_Delete(msg);
    if (!s) return NULL;
    n = strlen(s);
    out = (char *)realloc(s, n + 2);
    if (!out) {
        free(s);
        return NULL;
    }
    out[n] = '\n';
    out[n + 1] = '\0';
    return out;
}

static cJSON *envelope(const char *method, cJSON *params)
{
    cJSON *m = cJSON_CreateObject();
    if (!m) {
        cJSON_Delete(params);
        return NULL;
    }
    cJSON_AddStringToObject(m, "jsonrpc", "2.0");
    cJSON_AddStringToObject(m, "method", method);
    if (params) cJSON_AddItemToObject(m, "params", params);
    return m;
}

char *jr_make_request(int id, const char *method, cJSON *params)
{
    cJSON *m = envelope(method, params);
    if (m) cJSON_AddNumberToObject(m, "id", id);
    return finish(m);
}

char *jr_make_notification(const char *method, cJSON *params)
{
    return finish(envelope(method, params));
}

int jr_parse_response(const char *line, JrResponse *out)
{
    const cJSON *id, *err;
    memset(out, 0, sizeof *out);
    out->root = cJSON_Parse(line);
    if (!out->root || !cJSON_IsObject(out->root)) goto bad;
    id = cJSON_GetObjectItemCaseSensitive(out->root, "id");
    if (!cJSON_IsNumber(id)) goto bad; /* parse errors with id:null land here too */
    out->id = id->valueint;
    err = cJSON_GetObjectItemCaseSensitive(out->root, "error");
    if (cJSON_IsObject(err)) {
        const cJSON *code = cJSON_GetObjectItemCaseSensitive(err, "code");
        const cJSON *msg = cJSON_GetObjectItemCaseSensitive(err, "message");
        out->is_error = 1;
        out->code = cJSON_IsNumber(code) ? code->valueint : -32603;
        out->message = cJSON_IsString(msg) ? msg->valuestring : "unknown error";
        return 0;
    }
    out->result = cJSON_GetObjectItemCaseSensitive(out->root, "result");
    if (!out->result) goto bad;
    return 0;
bad:
    jr_free(out);
    return -1;
}

void jr_free(JrResponse *r)
{
    cJSON_Delete(r->root);
    memset(r, 0, sizeof *r);
}
