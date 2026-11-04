/* A small stand-in for a printer port monitor / driver component, written so that every function has an honest, specific name.
 * It exists to be compiled, stripped, and then named again by Jix: see tools/make_eval_corpus.py and docs/evaluation.md. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define NOINLINE __attribute__((noinline))
#define IOCTL_PM_GET_STATUS 0x00222000u
#define IOCTL_PM_RESET      0x00222004u
#define IOCTL_PM_SEND_JOB   0x00222008u

typedef struct { unsigned magic, version, length, crc; } JobHeader;
typedef struct { unsigned char *data; unsigned head, tail, size; } RingBuffer;
typedef struct { char port_name[32]; unsigned timeout_ms; unsigned retries; } PortConfig;

static unsigned crc_table[256];
static int crc_ready;
static RingBuffer g_queue;
static PortConfig g_config;

NOINLINE static void build_crc32_table(void)
{
    unsigned i, j, c;
    for (i = 0; i < 256; i++) {
        c = i;
        for (j = 0; j < 8; j++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        crc_table[i] = c;
    }
    crc_ready = 1;
}

NOINLINE static unsigned compute_crc32(const unsigned char *buf, unsigned len)
{
    unsigned c = 0xFFFFFFFFu, i;
    if (!crc_ready) build_crc32_table();
    for (i = 0; i < len; i++) c = crc_table[(c ^ buf[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

NOINLINE static int ring_init(RingBuffer *rb, unsigned size)
{
    rb->data = (unsigned char *)malloc(size);
    rb->head = rb->tail = 0;
    rb->size = rb->data ? size : 0;
    return rb->data != NULL;
}

NOINLINE static void ring_free(RingBuffer *rb)
{
    free(rb->data);
    rb->data = NULL;
    rb->size = rb->head = rb->tail = 0;
}

NOINLINE static unsigned ring_used(const RingBuffer *rb)
{
    return (rb->head + rb->size - rb->tail) % (rb->size ? rb->size : 1);
}

NOINLINE static int ring_push(RingBuffer *rb, const unsigned char *src, unsigned n)
{
    unsigned i;
    if (ring_used(rb) + n >= rb->size) return 0;
    for (i = 0; i < n; i++) {
        rb->data[rb->head] = src[i];
        rb->head = (rb->head + 1) % rb->size;
    }
    return 1;
}

NOINLINE static unsigned ring_pop(RingBuffer *rb, unsigned char *dst, unsigned max)
{
    unsigned n = 0;
    while (n < max && rb->tail != rb->head) {
        dst[n++] = rb->data[rb->tail];
        rb->tail = (rb->tail + 1) % rb->size;
    }
    return n;
}

NOINLINE static char *trim_whitespace(char *s)
{
    char *end;
    while (*s == ' ' || *s == '\t') s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) *--end = '\0';
    return s;
}

NOINLINE static int parse_config_line(PortConfig *cfg, char *line)
{
    char *eq = strchr(line, '=');
    char *key, *val;
    if (!eq) return 0;
    *eq = '\0';
    key = trim_whitespace(line);
    val = trim_whitespace(eq + 1);
    if (!strcmp(key, "port")) {
        strncpy(cfg->port_name, val, sizeof cfg->port_name - 1);
        cfg->port_name[sizeof cfg->port_name - 1] = '\0';
    } else if (!strcmp(key, "timeout")) {
        cfg->timeout_ms = (unsigned)atoi(val);
    } else if (!strcmp(key, "retries")) {
        cfg->retries = (unsigned)atoi(val);
    } else {
        return 0;
    }
    return 1;
}

NOINLINE static int load_config_file(PortConfig *cfg, const char *path)
{
    char line[128];
    int count = 0;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) count += parse_config_line(cfg, line);
    fclose(f);
    return count;
}

NOINLINE static void set_default_config(PortConfig *cfg)
{
    strcpy(cfg->port_name, "USB001");
    cfg->timeout_ms = 5000;
    cfg->retries = 3;
}

NOINLINE static int validate_job_header(const JobHeader *h, unsigned available)
{
    if (h->magic != 0x4A4F4221u) return 0;
    if (h->version == 0 || h->version > 3) return 0;
    return h->length + sizeof *h <= available;
}

NOINLINE static int parse_job_header(const unsigned char *buf, unsigned len, JobHeader *out)
{
    if (len < sizeof *out) return 0;
    memcpy(out, buf, sizeof *out);
    return validate_job_header(out, len);
}

NOINLINE static int verify_job_checksum(const JobHeader *h, const unsigned char *payload)
{
    return compute_crc32(payload, h->length) == h->crc;
}

NOINLINE static void format_status_message(char *out, unsigned n, unsigned queued, unsigned errors)
{
    snprintf(out, n, "queued=%u errors=%u port=%s", queued, errors, g_config.port_name);
}

NOINLINE static int open_printer_port(const char *name, HANDLE *out)
{
    char path[64];
    snprintf(path, sizeof path, "\\\\.\\%s", name);
    *out = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    return *out != INVALID_HANDLE_VALUE;
}

NOINLINE static int write_to_port(HANDLE h, const unsigned char *data, unsigned len)
{
    DWORD written = 0;
    if (!WriteFile(h, data, len, &written, NULL)) return 0;
    return written == len;
}

NOINLINE static int send_with_retries(HANDLE h, const unsigned char *data, unsigned len)
{
    unsigned attempt;
    for (attempt = 0; attempt <= g_config.retries; attempt++) {
        if (write_to_port(h, data, len)) return 1;
        Sleep(g_config.timeout_ms / (attempt + 1));
    }
    return 0;
}

NOINLINE static int enqueue_print_job(const unsigned char *buf, unsigned len)
{
    JobHeader h;
    if (!parse_job_header(buf, len, &h)) return 0;
    if (!verify_job_checksum(&h, buf + sizeof h)) return 0;
    return ring_push(&g_queue, buf, (unsigned)(sizeof h + h.length));
}

NOINLINE static int flush_job_queue(HANDLE port)
{
    unsigned char chunk[512];
    unsigned n, sent = 0;
    while ((n = ring_pop(&g_queue, chunk, sizeof chunk)) > 0) {
        if (!send_with_retries(port, chunk, n)) return -1;
        sent += n;
    }
    return (int)sent;
}

NOINLINE static int handle_ioctl_request(unsigned code, const unsigned char *in, unsigned in_len, char *out, unsigned out_len)
{
    switch (code) {
    case IOCTL_PM_GET_STATUS:
        format_status_message(out, out_len, ring_used(&g_queue), 0);
        return (int)strlen(out);
    case IOCTL_PM_RESET:
        ring_free(&g_queue);
        return ring_init(&g_queue, 4096) ? 0 : -1;
    case IOCTL_PM_SEND_JOB:
        return enqueue_print_job(in, in_len) ? 0 : -2;
    default:
        return -3;
    }
}

NOINLINE static int initialize_monitor(const char *config_path)
{
    set_default_config(&g_config);
    if (config_path) load_config_file(&g_config, config_path);
    return ring_init(&g_queue, 4096);
}

NOINLINE static void shutdown_monitor(void)
{
    ring_free(&g_queue);
}

int main(int argc, char **argv)
{
    char status[96];
    unsigned char job[64];
    JobHeader h = {0x4A4F4221u, 1, 8, 0};
    unsigned char payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    HANDLE port;
    if (!initialize_monitor(argc > 1 ? argv[1] : NULL)) return 1;
    h.crc = compute_crc32(payload, sizeof payload);
    memcpy(job, &h, sizeof h);
    memcpy(job + sizeof h, payload, sizeof payload);
    handle_ioctl_request(IOCTL_PM_SEND_JOB, job, (unsigned)(sizeof h + sizeof payload), status, sizeof status);
    handle_ioctl_request(IOCTL_PM_GET_STATUS, NULL, 0, status, sizeof status);
    puts(status);
    if (open_printer_port(g_config.port_name, &port)) {
        flush_job_queue(port);
        CloseHandle(port);
    }
    shutdown_monitor();
    return 0;
}
