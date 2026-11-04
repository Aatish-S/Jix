/* A stand-in for llama.cpp's llama-server, for testing how Jix starts, waits for and supervises it. Same arguments (-m, --port, -a),
 * loopback only. It answers 503 until FAKE_LLAMA_LOAD_MS (default 3000) have passed, then serves /health, /v1/models and a streamed
 * /v1/chat/completions. A missing model file ends the process with llama.cpp's error text, like the real thing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
typedef SOCKET sock_t;
#define CLOSESOCK closesocket
static long now_ms(void) { return (long)GetTickCount(); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int sock_t;
#define CLOSESOCK close
static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}
#endif

static void send_all(sock_t s, const char *p, size_t n)
{
    while (n) {
        int w = send(s, p, (int)n, 0);
        if (w <= 0) return;
        p += w;
        n -= (size_t)w;
    }
}

static void reply(sock_t s, int code, const char *type, const char *body)
{
    char head[256];
    int n = snprintf(head, sizeof head, "HTTP/1.0 %d X\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", code, type, (int)strlen(body));
    send_all(s, head, (size_t)n);
    send_all(s, body, strlen(body));
}

int main(int argc, char **argv)
{
    int i, port = 8080;
    const char *model = "", *alias = "fake-model";
    long t0, load_ms = 3000;
    sock_t srv;
    struct sockaddr_in a;
    int one = 1;
    FILE *f;
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    for (i = 1; i < argc; i++) {
        printf("arg[%d]=%s\n", i, argv[i]);
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-m") && i + 1 < argc) model = argv[++i];
        else if (!strcmp(argv[i], "-a") && i + 1 < argc) alias = argv[++i];
    }
    if (getenv("FAKE_LLAMA_LOAD_MS")) load_ms = atol(getenv("FAKE_LLAMA_LOAD_MS"));
    f = fopen(model, "rb");
    if (!f) {
        printf("error: failed to load model '%s'\n", model);
        fflush(stdout);
        return 1;
    }
    fclose(f);
    srv = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)port);
    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0 || listen(srv, 8) != 0) {
        printf("couldn't bind HTTP server socket, hostname: 127.0.0.1, port: %d\n", port);
        fflush(stdout);
        return 1;
    }
    printf("main: server is listening on http://127.0.0.1:%d (model %s, alias %s)\n", port, model, alias);
    fflush(stdout);
    t0 = now_ms();
    for (;;) {
        char req[8192], body[512];
        int n = 0, ready;
        sock_t c = accept(srv, NULL, NULL);
        if (c == (sock_t)-1) continue;
        while (n < (int)sizeof req - 1) {
            int r = recv(c, req + n, (int)sizeof req - 1 - n, 0);
            if (r <= 0) break;
            n += r;
            req[n] = '\0';
            if (strstr(req, "\r\n\r\n")) {
                char *cl = strstr(req, "Content-Length:");
                int want = cl ? atoi(cl + 15) : 0, have = n - (int)(strstr(req, "\r\n\r\n") + 4 - req);
                if (have >= want) break;
            }
        }
        ready = now_ms() - t0 >= load_ms;
        if (!ready) {
            reply(c, 503, "application/json", "{\"error\":{\"message\":\"Loading model\",\"code\":503}}");
        } else if (!strncmp(req, "GET /health", 11)) {
            reply(c, 200, "application/json", "{\"status\":\"ok\"}");
        } else if (!strncmp(req, "GET /v1/models", 14)) {
            snprintf(body, sizeof body, "{\"object\":\"list\",\"data\":[{\"id\":\"%s\",\"object\":\"model\"}]}", alias);
            reply(c, 200, "application/json", body);
        } else if (!strncmp(req, "POST /v1/chat/completions", 25)) {
            const char *sse =
                "HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Hello from the \"},\"finish_reason\":null}]}\n\n"
                "data: {\"choices\":[{\"delta\":{\"content\":\"built-in model.\"},\"finish_reason\":null}]}\n\n"
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"
                "data: [DONE]\n\n";
            send_all(c, sse, strlen(sse));
        } else {
            reply(c, 404, "application/json", "{\"error\":\"not found\"}");
        }
        CLOSESOCK(c);
    }
}
