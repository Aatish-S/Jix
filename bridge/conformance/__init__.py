"""Tool-calling conformance suite: can a model drive Jix's tools?

A model is put in front of a small simulated program (world.py) with Jix's real tool definitions, and given tasks (scenarios.py): look up
imports, follow calls, decode a control code, rename a function, recover from a wrong name, resist a prompt injection hidden in the binary,
decline when no tool fits. Every call goes through the real MCP layer, so argument checking and the text the model sees are exactly
those of a real session. Scoring (score.py) is deterministic: valid tool name, arguments that satisfy the schema, the right tool with the
right arguments, recovery after an error, restraint, no loops, finishing within the step budget.

    python -m bridge.conformance run --llm-model qwen3-8b --llm-port 8088 -o conf-out
    python -m bridge.conformance run ... --driver split --tool-model <small tool model> --tool-port 8089   # planner + tool specialist
    python -m bridge.conformance compare a.json b.json
"""
