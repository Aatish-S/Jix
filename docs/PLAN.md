# Implementation plan
1. Bridge (Python): PyGhidra + loopback TCP, JSON-RPC 2.0 line protocol. [done, untested vs real Ghidra]
2. MCP layer (C): cJSON, non-blocking clients for the bridge and Ollama, MCP tool registry. [done, tested]
   (Ollama /api/chat with tools) exposing tools refactor_binary_logic, flag_buffer_overflows
   with strict JSON-schema output; non-blocking, request-id correlated.
3. Nuklear UI (C, GDI): three panes, single-threaded, per-frame socket pump. [done, tested under Wine]
   WM_TIMER/PeekMessage loop; inject-refactored-code button.
4. Integration: packaging, smoke tests on a sample printer-driver DLL, CI on GitHub.
