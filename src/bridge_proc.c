#include "bridge_proc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define SEP "\\"
#else
#define SEP "/"
#endif

#include "netio.h"

static int file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f) fclose(f);
    return f != NULL;
}

/* ---- discovery ------------------------------------------------------------ */

int bp_looks_like_ghidra(const char *dir)
{
    char p[1024];
    if (!dir || !*dir) return 0;
    snprintf(p, sizeof p, "%s" SEP "Ghidra" SEP "application.properties", dir);
    return file_exists(p);
}

#ifdef _WIN32
/* Tests `dir` and each folder directly inside it (zips are often extracted into a same-named subfolder). */
static int ghidra_in(const char *dir, char *out, size_t n)
{
    char pat[1024];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    if (bp_looks_like_ghidra(dir)) {
        snprintf(out, n, "%s", dir);
        return 1;
    }
    snprintf(pat, sizeof pat, "%s\\*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char sub[1024];
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == '.') continue;
        snprintf(sub, sizeof sub, "%s\\%s", dir, fd.cFileName);
        if (bp_looks_like_ghidra(sub)) {
            snprintf(out, n, "%s", sub);
            FindClose(h);
            return 1;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 0;
}

/* Looks for ghidra* folders inside `parent`. */
static int ghidra_under(const char *parent, char *out, size_t n)
{
    char pat[1024];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(pat, sizeof pat, "%s\\ghidra*", parent);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char cand[1024];
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        snprintf(cand, sizeof cand, "%s\\%s", parent, fd.cFileName);
        if (ghidra_in(cand, out, n)) {
            FindClose(h);
            return 1;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 0;
}
#endif

int bp_find_ghidra(const char *configured, char *out, size_t n)
{
    const char *env = getenv("GHIDRA_INSTALL_DIR");
    if (configured && *configured) { /* an explicit choice is honoured as long as it is a Ghidra folder */
        if (bp_looks_like_ghidra(configured)) {
            snprintf(out, n, "%s", configured);
            return 1;
        }
#ifdef _WIN32
        if (ghidra_in(configured, out, n)) return 1;
#endif
        return 0;
    }
    if (env && *env && bp_looks_like_ghidra(env)) {
        snprintf(out, n, "%s", env);
        return 1;
    }
#ifdef _WIN32
    {
        const char *home = getenv("USERPROFILE");
        char dir[1024];
        if (home && *home) {
            snprintf(dir, sizeof dir, "%s\\Downloads", home);
            if (ghidra_under(dir, out, n)) return 1;
            if (ghidra_under(home, out, n)) return 1;
            snprintf(dir, sizeof dir, "%s\\Desktop", home);
            if (ghidra_under(dir, out, n)) return 1;
        }
        if (ghidra_under("C:", out, n)) return 1;
        if (ghidra_under("C:\\Program Files", out, n)) return 1;
        if (ghidra_under("D:", out, n)) return 1;
    }
#endif
    return 0;
}

/* Copies `dir` minus its last `k` components into out; returns 0 if there are fewer than k to remove. */
static int strip_components(const char *dir, int k, char *out, size_t n)
{
    size_t len = strlen(dir);
    if (len >= n) return 0;
    memcpy(out, dir, len + 1);
    while (k-- > 0) {
        while (len > 1 && (out[len - 1] == '\\' || out[len - 1] == '/')) out[--len] = '\0';
        while (len > 0 && out[len - 1] != '\\' && out[len - 1] != '/') len--;
        if (len == 0) return 0;
        while (len > 1 && (out[len - 1] == '\\' || out[len - 1] == '/') && !(len == 3 && out[1] == ':')) len--;
        out[len] = '\0';
    }
    return 1;
}

int bp_find_bridge_root(const char *exe_dir, const char *configured, char *out, size_t n)
{
    char probe[1100], dir[1024];
    int k;
    if (configured && *configured) {
        snprintf(probe, sizeof probe, "%s" SEP "bridge" SEP "__main__.py", configured);
        if (!file_exists(probe)) return 0;
        snprintf(out, n, "%s", configured);
        return 1;
    }
    if (!exe_dir || !*exe_dir) return 0;
    for (k = 0; k < 3; k++) { /* the exe folder, then up to two parents (build/jix.exe lives one below the repo) */
        if (!strip_components(exe_dir, k, dir, sizeof dir)) break;
        snprintf(probe, sizeof probe, "%s" SEP "bridge" SEP "__main__.py", dir);
        if (file_exists(probe)) {
            snprintf(out, n, "%s", dir);
            return 1;
        }
    }
    return 0;
}

void bp_find_python(const char *configured, const char *bridge_root, char *out, size_t n)
{
    char probe[1024];
    if (configured && *configured) {
        snprintf(out, n, "%s", configured);
        return;
    }
    if (bridge_root && *bridge_root) {
        snprintf(probe, sizeof probe, "%s" SEP ".venv" SEP "Scripts" SEP "python.exe", bridge_root);
        if (file_exists(probe)) {
            snprintf(out, n, "%s", probe);
            return;
        }
        snprintf(probe, sizeof probe, "%s" SEP ".venv" SEP "bin" SEP "python", bridge_root);
        if (file_exists(probe)) {
            snprintf(out, n, "%s", probe);
            return;
        }
    }
    snprintf(out, n, "python");
}

int bp_build_command(const char *python, const char *host, int port, const char *project_dir, char *out, size_t n)
{
    int w = snprintf(out, n, "\"%s\" -m bridge --host %s --port %d --project-dir \"%s\"", python, host, port,
                     project_dir);
    return w > 0 && (size_t)w < n ? 0 : -1;
}

/* ---- diagnosis ------------------------------------------------------------ */

void bp_log_tail(const char *log_path, char *out, size_t n)
{
    FILE *f = fopen(log_path, "rb");
    char buf[8192], *lines[8];
    size_t len, i;
    int nl = 0, k;
    if (n) out[0] = '\0';
    if (!f || n == 0) {
        if (f) fclose(f);
        return;
    }
    fseek(f, 0, SEEK_END);
    len = (size_t)ftell(f);
    if (len > sizeof buf - 1) {
        fseek(f, -(long)(sizeof buf - 1), SEEK_END);
        len = sizeof buf - 1;
    } else {
        fseek(f, 0, SEEK_SET);
    }
    len = fread(buf, 1, len, f);
    fclose(f);
    buf[len] = '\0';
    /* walk lines from the end, keeping up to 3 that carry information */
    {
        char *end = buf + len;
        while (end > buf && nl < 3) {
            char *start = end;
            while (start > buf && start[-1] != '\n') start--;
            {
                char *s = start, *e = end;
                while (e > s && (e[-1] == '\r' || e[-1] == '\n' || e[-1] == ' ')) e--;
                while (s < e && *s == ' ') s++;
                if (e > s && strncmp(s, "WARNING:", 8) != 0) {
                    *e = '\0';
                    lines[nl++] = s;
                }
            }
            end = start > buf ? start - 1 : buf;
        }
    }
    for (k = nl - 1, i = 0; k >= 0; k--) {
        int w = snprintf(out + i, n - i, "%s%s", i ? " | " : "", lines[k]);
        if (w < 0 || (size_t)w >= n - i) break;
        i += (size_t)w;
    }
}

static int has(const char *hay, const char *needle) { return strstr(hay, needle) != NULL; }

const char *bp_diagnose(const char *t)
{
    if (!t) return "";
    if (has(t, "No module named 'pyghidra'") || has(t, "No module named pyghidra") || has(t, "No module named 'jpype'"))
        return "PyGhidra is not installed for this Python. Run: python -m pip install pyghidra (or set the Python path in Settings).";
    if (has(t, "GHIDRA_INSTALL_DIR is not set"))
        return "Ghidra was not found. Set the Ghidra folder in Settings (the one containing ghidraRun.bat).";
    if (has(t, "cannot start server") || has(t, "address already in use") || has(t, "10048") ||
        has(t, "Only one usage of each socket address"))
        return "The bridge port is already used by another program. Change the bridge port in Settings.";
    if (has(t, "JAVA_HOME") || has(t, "Unable to find Java") || has(t, "No JDK") || has(t, "JVMNotFound") ||
        has(t, "Unsupported Java"))
        return "Ghidra needs JDK 21 or newer. Install one, or set JAVA_HOME.";
    if (has(t, "No module named bridge") || has(t, "No module named 'bridge'"))
        return "Python could not find the bridge package. Set the bridge folder in Settings.";
    if (has(t, "ModuleNotFoundError")) return "A Python package is missing for the bridge; install it into the Python used for the bridge.";
    return "";
}

/* ---- process control (Windows) -------------------------------------------- */

#ifdef _WIN32

static void set_err(char *err, size_t n, const char *what)
{
    char msg[200] = "";
    DWORD e = GetLastError();
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e, 0, msg, sizeof msg, NULL);
    {
        size_t l = strlen(msg);
        while (l && (msg[l - 1] == '\r' || msg[l - 1] == '\n' || msg[l - 1] == ' ' || msg[l - 1] == '.')) msg[--l] = '\0';
    }
    snprintf(err, n, "%s: %s (error %lu)", what, msg[0] ? msg : "failed", (unsigned long)e);
}

int bp_start(BridgeProc *p, const char *cmdline, const char *workdir, const char *log_path, const char *env_name,
             const char *env_value, char *err, size_t n)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE log, nul, job;
    char cmd[2048];
    DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;

    bp_stop(p);
    memset(p, 0, sizeof *p);
    snprintf(p->log_path, sizeof p->log_path, "%s", log_path);
    if (strlen(cmdline) >= sizeof cmd) {
        snprintf(err, n, "bridge command line is too long");
        return -1;
    }
    snprintf(cmd, sizeof cmd, "%s", cmdline);

    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    log = CreateFileA(log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS,
                      FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) {
        set_err(err, n, "cannot create the bridge log");
        return -1;
    }
    nul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);

    if (env_name && env_value) SetEnvironmentVariableA(env_name, env_value);
    SetEnvironmentVariableA("PYTHONUTF8", "1"); /* log lines with non-ASCII text must not crash the bridge */
    SetEnvironmentVariableA("PYTHONUNBUFFERED", "1");

    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = log;
    si.hStdError = log;
    si.hStdInput = nul != INVALID_HANDLE_VALUE ? nul : NULL;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, flags, NULL, workdir && *workdir ? workdir : NULL, &si, &pi)) {
        set_err(err, n, "cannot start the bridge");
        CloseHandle(log);
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        return -1;
    }
    CloseHandle(log); /* the child holds its own copies */
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);

    /* kill-on-close job: if Jix dies the bridge (and the JVM it spawned) die with it */
    job = CreateJobObjectA(NULL, NULL);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
        memset(&li, 0, sizeof li);
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) ||
            !AssignProcessToJobObject(job, pi.hProcess)) {
            CloseHandle(job);
            job = NULL; /* still runs; just won't be reaped automatically */
        }
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    p->process = pi.hProcess;
    p->job = job;
    p->state = BP_RUNNING;
    p->started_ms = nb_now_ms();
    err[0] = '\0';
    return 0;
}

void bp_poll(BridgeProc *p)
{
    DWORD code;
    char tail[300];
    const char *hint;
    if (p->state != BP_RUNNING || !p->process) return;
    if (!GetExitCodeProcess((HANDLE)p->process, &code) || code == STILL_ACTIVE) return;
    p->exit_code = code;
    p->state = BP_EXITED;
    CloseHandle((HANDLE)p->process);
    p->process = NULL;
    if (p->job) {
        CloseHandle((HANDLE)p->job); /* reaps anything the bridge left behind */
        p->job = NULL;
    }
    bp_log_tail(p->log_path, tail, sizeof tail);
    hint = p->diagnose ? p->diagnose(tail) : bp_diagnose(tail);
    snprintf(p->err, sizeof p->err, "%s exited (code %lu). %s%s%s", p->what ? p->what : "The Ghidra bridge", code, hint, hint[0] ? " " : "",
             tail[0] ? tail : "");
}

int bp_running(const BridgeProc *p) { return p->state == BP_RUNNING; }

void bp_stop(BridgeProc *p)
{
    if (p->process) {
        if (p->state == BP_RUNNING) TerminateProcess((HANDLE)p->process, 0);
        WaitForSingleObject((HANDLE)p->process, 2000);
        CloseHandle((HANDLE)p->process);
        p->process = NULL;
    }
    if (p->job) {
        CloseHandle((HANDLE)p->job);
        p->job = NULL;
    }
    if (p->state == BP_RUNNING) p->state = BP_IDLE;
}

#else /* not Windows: the bridge is started by hand */

int bp_start(BridgeProc *p, const char *cmdline, const char *workdir, const char *log_path, const char *env_name,
             const char *env_value, char *err, size_t n)
{
    (void)p; (void)cmdline; (void)workdir; (void)log_path; (void)env_name; (void)env_value;
    snprintf(err, n, "starting the bridge from the app is only supported on Windows");
    return -1;
}
void bp_poll(BridgeProc *p) { (void)p; }
int bp_running(const BridgeProc *p) { (void)p; return 0; }
void bp_stop(BridgeProc *p) { (void)p; }

#endif
