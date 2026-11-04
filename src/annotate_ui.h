/* Portable (no Win32) helpers behind the Auto-annotate window: building the bridge request from the model settings,
 * and reading the progress the bridge reports. Kept apart from main.c so they can be unit-tested. */
#ifndef ANNOTATE_UI_H
#define ANNOTATE_UI_H

#include <stddef.h>

#include "cJSON.h"
#include "llm.h"

/* Which function names count as "still needs a name" (sent to the bridge as options.name_mode). */
enum { ANN_NAMES_AUTO = 0, ANN_NAMES_UNNAMED, ANN_NAMES_OBFUSCATED, ANN_NAMES_ALL, ANN_NAME_MODES };

typedef struct {
    int max_functions; /* 0 = all */
    int min_size;
    int dry_run;
    int comments;
    int resume;
    int name_mode; /* ANN_NAMES_* */
} AnnOptions;

typedef struct {
    char state[16];   /* idle | running | done | error */
    char phase[48];
    char stopped[120]; /* why it ended: finished, cancelled, time limit ... */
    char error[220];
    int done, total;
    int renamed, proposed, abstained, failed, skipped;
    double elapsed_s;
    long requests, prompt_tokens, completion_tokens;
} AnnStatus;

void annotate_options_defaults(AnnOptions *o);
/* The bridge's word for a mode ("auto", "unnamed", "obfuscated", "all"); out-of-range values read as "auto". */
const char *annotate_name_mode_id(int mode);
/* What the Annotate window shows for a mode. */
const char *annotate_name_mode_label(int mode);
/* The "annotate_start" parameters {llm, options, resume}. NULL when the model settings cannot be used (no model name). */
cJSON *annotate_build_start(const LlmConfig *llm, const AnnOptions *o, char *err, size_t errn);
/* Fills `st` from an annotate_status result (missing fields stay 0/empty). Returns 0, or -1 if `result` is not an object. */
int annotate_parse_status(const cJSON *result, AnnStatus *st);
int annotate_is_running(const AnnStatus *st);
/* "37 / 120" or "loading call graph" - what to show beside the progress bar. */
void annotate_progress_text(const AnnStatus *st, char *out, size_t n);
/* 0..1 for the progress bar. */
float annotate_fraction(const AnnStatus *st);
/* One display line for an entry of status.recent: "0x... old -> new (0.85)  summary" or "... [abstained: reason]". */
void annotate_format_entry(const cJSON *entry, char *out, size_t n);
/* Parses a number the user typed ("", "25", " 7 "); returns `fallback` when empty or invalid, never negative. */
int annotate_parse_count(const char *text, int fallback);

#endif
