# Setup: one click, then everything starts by itself

```
Setup Jix.bat      (once; run it again any time: finished steps are skipped and interrupted downloads resume)
Start Jix.bat
```

`Setup Jix.bat` runs `tools\setup_jix.py`. It needs only Python 3.10+ (`py -3`) and an internet connection. Nothing is installed system-wide:
everything goes into `<jix folder>\runtime` (and a `.venv` next to it), and `%APPDATA%\Jix\settings.json` is configured.

## What it does

1. **Looks at your hardware** (`nvidia-smi` for the GPU and its memory, Windows for RAM) and **chooses a model, a context size and how many
   layers go on the GPU** so the model fits (the plan is shown before anything is downloaded; `--dry-run` shows it and stops):

   | GPU memory | model | context |
   |---|---|---|
   | 8 GB (e.g. laptop RTX 4070) | Qwen3-8B Q4_K_M (5.0 GB) | 12288 |
   | 12 GB | Qwen3-8B | 32768 |
   | 16 GB or more | Qwen3-14B Q4_K_M (9.0 GB) | 16384 to 32768 |
   | under 6 GB | Qwen3-4B Q4_K_M (2.5 GB) | 8192+ |
   | AMD / Intel GPU | Qwen3-4B, Vulkan build | 12288 (`--model 8b` if it has 8 GB+) |
   | no GPU | Qwen3-4B on the CPU | 8192 (slow: a few tokens per second) |

   The fit is an estimate: weights + KV cache (`2 x layers x 8 KV heads x 128 x 2 bytes` per token) + 0.8 GB overhead, within 90% of the
   GPU's memory. If a model cannot fit entirely, part of it runs on the CPU. Override with `--model 4b|8b|14b`, `--vram-gb N`.
2. **Java**: if no Java 21+ is found it downloads Eclipse Temurin JDK 21 (what Ghidra needs).
3. **Ghidra** (latest release) and **PyGhidra** into `.venv`.
4. **llama.cpp's `llama-server`**: the Windows build that suits the GPU (a CUDA 12.x build and its runtime for NVIDIA, else Vulkan, else
   CPU). The asset is discovered from the latest release at run time rather than assumed; `--llama-url` gives a specific zip.
5. **The model**: the official Qwen GGUF from Hugging Face, resumable, checked against its published SHA-256.
6. **Writes the settings** (provider *Built-in model*, the paths, the context, the Ghidra and Java locations). Your other settings are kept
   (a backup is written next to the file).
7. **Checks the model**: starts it, waits until it is ready, asks for a JSON answer and reports the load time and tokens per second.
   `setup_jix.py --check` repeats just this.

## What Jix does after that

When Jix starts it starts **Ghidra's bridge** and, with the *Built-in model* provider, **llama-server** (hidden, loopback only, log in
`%APPDATA%\Jix\llm.log`), and stops both when it closes (also if it crashes). The banner shows the model's state: amber while loading,
green when ready, red if it failed, with a plain explanation (out of GPU memory, port in use, model file missing ...) and the log tail.
If something is already answering on the model port Jix uses it and does not start a second server. Open a folder of programs and
everything works as before, with the model ready.

*File > Restart Model Server*, *Show Model Server Log* and *Settings > Connections > Built-in model* (paths, GPU layers, parallel
requests, extra arguments) are there when you need them.

## Why llama.cpp and Qwen3, and not AirLLM

AirLLM reads the whole model from disk for every token: for any useful model that is tens of seconds per token (the README's own
estimate is hours for one answer), it has never been run here, and we could not confirm it supports the Qwen3 family. `llama-server` is
one executable plus one file, speaks the OpenAI API Jix already uses, does tool calling natively (`--jinja`) and runs at normal speed on a
laptop GPU. Qwen3 has Apache-2.0 weights, a thinking mode that Jix separates from the answer, and tool calling that the model card calls a
strength. The one model also plays the *reasoner* (the agent's `consult_reasoner` tool, with thinking on).

A separate small tool-calling specialist (for example a 1B fine-tune) is not used by default: such models are trained to format one call from
a schema, while Jix's agent must choose among 33 tools over several steps. If you want to try one, the conformance suite on the roadmap is
how to decide with numbers.

## Troubleshooting

| symptom | what to do |
|---|---|
| "llama-server not found" / "no model" in the banner or Settings | run `Setup Jix.bat` again, or set the paths in Settings > Built-in model |
| "does not fit in GPU memory" | Settings > Built-in model: lower *GPU layers*, or lower *Context* in the model section above; or `--model 4b` |
| "port is already in use" | another program (or an old model server) holds port 8088; close it or change the port |
| a DLL is missing next to llama-server | run setup again: it downloads the CUDA runtime that matches the build |
| Ghidra will not start | `File > Show Bridge Log`; check Java 21+ (setup downloads one into `runtime\jdk`) |
| `setup_jix.py --check` is slow | the first load reads the model from disk; later starts are faster |
| a corporate proxy blocks GitHub or Hugging Face | download the files by hand: put the llama.cpp zip's contents into `runtime\llama`, the `.gguf` into `runtime\models` |

Everything stays on this machine: the model server and the bridge listen on 127.0.0.1 only, and the only network use is the downloads
during setup.
