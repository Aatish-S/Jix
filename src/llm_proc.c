#include "llm_proc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define SEP "\\"
#else
#include <dirent.h>
#include <sys/stat.h>
#define SEP "/"
#endif

static int is_file(const char *path)
{
    FILE *f;
    if (!path || !*path) return 0;
    f = fopen(path, "rb");
    if (f) fclose(f);
    return f != NULL;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix), i;
    if (b > a) return 0;
    for (i = 0; i < b; i++)
        if (tolower((unsigned char)s[a - b + i]) != tolower((unsigned char)suffix[i])) return 0;
    return 1;
}

static int name_matches(const char *entry, const char *want)
{
    if (want[0] == '.') return ends_with(entry, want); /* ".gguf": any file with this ending */
    return strlen(entry) == strlen(want) && ends_with(entry, want);
}

int lp_find_file(const char *root, const char *name, int depth, char *out, size_t n)
{
    char path[1024];
#ifdef _WIN32
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(path, sizeof path, "%s\\*", root);
    h = FindFirstFileA(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.') continue;
        snprintf(path, sizeof path, "%s\\%s", root, fd.cFileName);
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            if (name_matches(fd.cFileName, name)) {
                snprintf(out, n, "%s", path);
                FindClose(h);
                return 1;
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    if (depth <= 0) return 0;
    snprintf(path, sizeof path, "%s\\*", root);
    h = FindFirstFileA(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.' || !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        snprintf(path, sizeof path, "%s\\%s", root, fd.cFileName);
        if (lp_find_file(path, name, depth - 1, out, n)) {
            FindClose(h);
            return 1;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 0;
#else
    DIR *d = opendir(root);
    struct dirent *e;
    if (!d) return 0;
    while ((e = readdir(d)) != NULL) { /* files first, so a file here wins over one deeper down */
        struct stat st;
        if (e->d_name[0] == '.') continue;
        snprintf(path, sizeof path, "%s/%s", root, e->d_name);
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode) && name_matches(e->d_name, name)) {
            snprintf(out, n, "%s", path);
            closedir(d);
            return 1;
        }
    }
    rewinddir(d);
    while (depth > 0 && (e = readdir(d)) != NULL) {
        struct stat st;
        if (e->d_name[0] == '.') continue;
        snprintf(path, sizeof path, "%s/%s", root, e->d_name);
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode) && lp_find_file(path, name, depth - 1, out, n)) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
#endif
}

static int is_dir(const char *path)
{
#ifdef _WIN32
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

int lp_find_runtime(const char *exe_dir, const char *data_dir, char *out, size_t n)
{
    static const char *const up[] = {"", SEP "..", SEP ".." SEP ".."};
    char p[1024], q[1024];
    size_t i;
    if (exe_dir && *exe_dir) {
        for (i = 0; i < sizeof up / sizeof up[0]; i++) {
            snprintf(p, sizeof p, "%s%s" SEP "runtime", exe_dir, up[i]);
            snprintf(q, sizeof q, "%s" SEP "llama", p);
            if (is_dir(q)) {
                snprintf(out, n, "%s", p);
                return 1;
            }
        }
    }
    if (data_dir && *data_dir) {
        snprintf(p, sizeof p, "%s" SEP "runtime", data_dir);
        if (is_dir(p)) {
            snprintf(out, n, "%s", p);
            return 1;
        }
    }
    return 0;
}

int lp_find_server(const char *configured, const char *runtime, char *out, size_t n)
{
    char dir[1024];
    if (configured && *configured) {
        if (!is_file(configured)) return 0;
        snprintf(out, n, "%s", configured);
        return 1;
    }
    if (!runtime || !*runtime) return 0;
    snprintf(dir, sizeof dir, "%s" SEP "llama", runtime);
    return lp_find_file(dir, "llama-server.exe", 3, out, n) || lp_find_file(dir, "llama-server", 3, out, n);
}

int lp_find_model(const char *configured, const char *runtime, char *out, size_t n)
{
    char dir[1024];
    if (configured && *configured) {
        if (!is_file(configured)) return 0;
        snprintf(out, n, "%s", configured);
        return 1;
    }
    if (!runtime || !*runtime) return 0;
    snprintf(dir, sizeof dir, "%s" SEP "models", runtime);
    return lp_find_file(dir, ".gguf", 1, out, n);
}

int lp_build_command(const char *server, const char *model, int port, int gpu_layers, int ctx, int parallel, const char *alias,
                     const char *extra, char *out, size_t n)
{
    int w;
    if (parallel < 1) parallel = 1;
    if (ctx < 1024) ctx = 1024;
    w = snprintf(out, n, "\"%s\" -m \"%s\" --host 127.0.0.1 --port %d -c %d -ngl %d -np %d --jinja", server, model, port, ctx * parallel,
                 gpu_layers < 0 ? 0 : gpu_layers, parallel);
    if (w < 0 || (size_t)w >= n) return -1;
    if (alias && *alias && !strpbrk(alias, "\"\r\n")) {
        int w2 = snprintf(out + w, n - (size_t)w, " -a \"%s\"", alias);
        if (w2 < 0 || (size_t)w2 >= n - (size_t)w) return -1;
        w += w2;
    }
    if (extra && *extra) {
        int w2 = snprintf(out + w, n - (size_t)w, " %s", extra);
        if (w2 < 0 || (size_t)w2 >= n - (size_t)w) return -1;
    }
    return 0;
}

static int has(const char *text, const char *needle)
{
    size_t nl = strlen(needle), i, tl = strlen(text);
    if (nl > tl) return 0;
    for (i = 0; i + nl <= tl; i++) {
        size_t j;
        for (j = 0; j < nl; j++)
            if (tolower((unsigned char)text[i + j]) != tolower((unsigned char)needle[j])) break;
        if (j == nl) return 1;
    }
    return 0;
}

const char *lp_diagnose(const char *t)
{
    if (!t) return "";
    if (has(t, "out of memory") || has(t, "cudaMalloc failed") || has(t, "failed to allocate") || has(t, "unable to allocate"))
        return "The model does not fit in GPU memory. In Settings > Built-in model lower the GPU layers or the context size (or pick a smaller model).";
    if (has(t, "no CUDA-capable device") || has(t, "CUDA driver version is insufficient") || has(t, "ggml_cuda_init: failed"))
        return "No usable NVIDIA GPU or driver. Update the driver, or use the Vulkan/CPU build of llama.cpp, or set GPU layers to 0.";
    if (has(t, "failed to load model") || has(t, "unable to load model") || has(t, "error loading model") || has(t, "gguf_init_from_file"))
        return "llama-server could not load the model file. Check the model path in Settings > Built-in model, and that the download finished (run setup again).";
    if (has(t, "address already in use") || has(t, "couldn't bind") || has(t, "failed to bind") || has(t, "Only one usage"))
        return "The model server's port is already in use. Close the other program or change the port in Settings.";
    if (has(t, "unknown argument") || has(t, "invalid argument") || has(t, "unrecognized"))
        return "This llama-server does not understand one of its arguments. Clear 'Extra arguments' in Settings > Built-in model, or update llama.cpp.";
    if (has(t, "cudart64") || has(t, "ggml-cuda.dll") || has(t, "0xc0000135") || has(t, "was not found"))
        return "A DLL that llama-server needs is missing next to it. Run setup again: it downloads the matching CUDA runtime.";
    return "";
}
