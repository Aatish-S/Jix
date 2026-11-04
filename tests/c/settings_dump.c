/* Loads a settings.json with Jix's own loader and prints what it understood (used by tests/test_setup.py). */
#include <stdio.h>

#include "settings.h"

int main(int argc, char **argv)
{
    Settings s;
    char err[200] = "";
    if (argc < 2) return 2;
    if (settings_load(&s, argv[1]) < 0) {
        printf("LOAD_FAILED\n");
        return 1;
    }
    printf("provider=%d\nhost=%s\nport=%d\npath=%s\nmodel=%s\nnum_ctx=%d\nthink=%d\n", (int)s.llm.provider, s.llm.host, s.llm.port, s.llm.path,
           s.llm.model, s.llm.num_ctx, s.llm.think);
    printf("builtin_autostart=%d\nllama_server=%s\nmodel_path=%s\ngpu_layers=%d\nparallel=%d\n", s.builtin_autostart, s.llama_server, s.model_path,
           s.llama_gpu_layers, s.llama_parallel);
    printf("ghidra_dir=%s\npython=%s\nbridge_dir=%s\njava_home=%s\nbridge_autostart=%d\nreasoner=%s\nagent_mode=%d\nzoom=%d\n", s.ghidra_dir,
           s.python_cmd, s.bridge_dir, s.java_home, s.bridge_autostart, s.reasoner_model, s.agent_mode, s.zoom_pct);
    printf("valid=%d\n", settings_validate(&s, err, sizeof err) == 0);
    return 0;
}
