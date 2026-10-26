/* MCP layer: tool registry, MCP JSON-RPC envelopes, prompt construction.
 *
 * The analysis tools are declared once, in MCP's own shape (name, description,
 * inputSchema). The same declaration is (a) served as an MCP `tools/list`
 * result, (b) translated into an Ollama function-calling tool so the local
 * model is forced into schema-shaped output, and (c) used to build the
 * `tools/call` envelope for the result.
 */
#ifndef MCP_H
#define MCP_H

#include <stddef.h>

#include "cJSON.h"

typedef struct {
    const char *name;
    const char *description;
    const char *input_schema; /* JSON Schema (as JSON text) = shape of the structured result */
    const char *task_prompt;  /* tool-specific instructions appended to the system prompt */
    int numbered_lines;       /* show the model "NNN| code" so it can cite line numbers */
} McpTool;

#define TOOL_REFACTOR "refactor_binary_logic"
#define TOOL_OVERFLOW "flag_buffer_overflows"

const McpTool *mcp_tool_find(const char *name);
const McpTool *mcp_tool_at(size_t i);
size_t mcp_tool_count(void);

/* MCP protocol messages (JSON-RPC 2.0, one line each, caller frees). */
char *mcp_initialize_request(int id);
char *mcp_tools_list_request(int id);
char *mcp_tools_call_request(int id, const char *tool, cJSON *arguments /* consumed */);
/* Result object for a `tools/list` call: {"tools":[...]} */
cJSON *mcp_tools_list_result(void);
/* Wraps a structured tool result in MCP's CallToolResult shape. */
cJSON *mcp_call_tool_result(const cJSON *structured, int is_error);

/* Ollama /api/chat `tools[]` entry for an MCP tool. */
cJSON *mcp_to_ollama_tool(const McpTool *t);

/* Chat messages for one analysis run. `code_budget` caps the code bytes sent
 * (context window protection); *truncated is set when the code was cut.
 * tool == NULL builds a free-form Q&A system prompt. */
cJSON *mcp_build_messages(const McpTool *tool, const char *func_name, const char *func_addr,
                          const char *code, size_t code_budget, int *truncated);

#endif
