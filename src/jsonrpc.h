/* JSON-RPC 2.0 message helpers (used for both the Ghidra bridge and MCP envelopes). */
#ifndef JSONRPC_H
#define JSONRPC_H

#include "cJSON.h"

/* Serialises a request as one line ("...\n"). Takes ownership of `params`
 * (may be NULL). Caller frees the returned string. */
char *jr_make_request(int id, const char *method, cJSON *params);
/* Notification: no id, no response expected. */
char *jr_make_notification(const char *method, cJSON *params);

typedef struct {
    cJSON *root;          /* owns everything below; NULL for synthetic errors */
    int id;
    const cJSON *result;  /* valid when !is_error */
    int is_error;
    int code;
    const char *message;  /* valid while root lives (or static for synthetic) */
} JrResponse;

/* 0 on success. -1 if the line is not a JSON-RPC response object. */
int jr_parse_response(const char *line, JrResponse *out);
void jr_free(JrResponse *r);

#endif
