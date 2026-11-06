# Build with MinGW-w64 (MSYS2 `make`, or cross-compiling from Linux), or run the native tests.
#   make            -> build/jix.exe
#   make test       -> unit + socket tests on the host (needs gcc + python3)
CC      ?= gcc
WINCC   ?= x86_64-w64-mingw32-gcc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra
INC      = -Isrc -Ithird_party
SRCS     = src/main.c src/activity.c src/netio.c src/jsonrpc.c src/mcp.c src/analysis.c src/bridge_client.c src/llm.c src/textview.c src/workspace.c src/settings.c src/probe.c src/highlight.c src/find.c src/bridge_proc.c src/agent.c src/annotate_ui.c src/bookmarks.c src/llm_proc.c src/palette.c src/mapview.c third_party/cJSON.c

# MSYS2/MinGW shells already have a native gcc targeting Windows.
ifeq ($(OS),Windows_NT)
WINCC = gcc
endif

all: build/jix.exe

build/jix.exe: $(SRCS) $(wildcard src/*.h) third_party/nuklear.h third_party/nuklear_gdi.h
	@mkdir -p build
	$(WINCC) $(CFLAGS) -Wno-unused-function -Wno-implicit-fallthrough -Wno-sign-compare $(INC) $(SRCS) -o $@ \
		-mwindows -lws2_32 -lgdi32 -lmsimg32 -luser32 -lcomdlg32 -lshell32 -lole32 -lcrypt32

# Reasoner -> Coder pipeline CLI (needs libcurl: apt install libcurl4-openssl-dev, or MSYS2 mingw-w64-x86_64-curl)
build/orch_cli: tools/orch_cli.c src/orchestrator.c src/netio.c src/mcp.c src/jsonrpc.c src/analysis.c third_party/cJSON.c $(wildcard src/*.h)
	@mkdir -p build
	$(CC) $(CFLAGS) -D_DEFAULT_SOURCE $(INC) tools/orch_cli.c src/orchestrator.c src/netio.c src/mcp.c src/jsonrpc.c \
		src/analysis.c third_party/cJSON.c -o $@ $(shell curl-config --cflags --libs 2>/dev/null || echo -lcurl) $(if $(filter Windows_NT,$(OS)),-lws2_32)

orch-cli: build/orch_cli

test:
	python3 -m unittest discover -s tests -v
	python3 tests/run_c_tests.py
	python3 tests/run_orch_tests.py

clean:
	rm -rf build

.PHONY: all test clean orch-cli
