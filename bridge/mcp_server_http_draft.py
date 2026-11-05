#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP Server for jix Architecture - Core Bridge & Telemetry

This is the main MCP server that orchestrates all reverse engineering tools,
handles JSON-RPC communication with the LLM inference server, and manages
telemetry data for adaptive decision-making.

Usage: python mcp_server.py --host 127.0.0.1 --port 9999
"""

import json
import os
import sys
import time
import uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, asdict
from datetime import datetime
import threading
import socket
import psutil
import platform

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.ghidra_analysis import ghidra_extract_vtable  # Example tool
from tools.ctypes_parse import ctypes_parse_struct  # Example tool


@dataclass
class TelemetryEntry:
    """Single telemetry entry for tracking tool execution metrics."""
    timestamp: str
    tool_name: str
    execution_time_ms: float
    exit_code: int
    token_usage: Optional[int] = None
    success_rate_history: List[float] = None
    
    def to_dict(self):
        return asdict(self)


class TelemetryManager:
    """
    Centralized telemetry manager that wraps all tool executions and aggregates
    metrics for the LLM's adaptive decision-making.
    
    Features:
      - Tracks execution_time_ms, exit_code, token_usage per tool call
      - Maintains success_rate_history for each tool (e.g., ghidra_extract_vtable 92%)
      - Aggregates telemetry into JSON strings for dynamic system prompt injection
    """
    
    def __init__(self, data_dir: str = "memory"):
        self.data_dir = data_dir
        self.telemetry_file = os.path.join(data_dir, "telemetry.jsonl")
        self.tool_stats: Dict[str, List[TelemetryEntry]] = {}
        self.lock = threading.Lock()
        
    def wrap_tool(self, tool_name: str):
        """
        Decorator factory to wrap any tool function with telemetry tracking.
        
        Usage:
            @telemetry_manager.wrap_tool("ghidra_extract_vtable")
            def my_tool(params): ...
        """
        def decorator(func):
            def wrapper(*args, **kwargs):
                start_time = time.time()
                
                try:
                    result = func(*args, **kwargs)
                    exit_code = 0
                    
                    # Estimate token usage (rough approximation based on execution time)
                    exec_time_ms = (time.time() - start_time) * 1000
                    token_usage = int(exec_time_ms / 2.5) if exec_time_ms > 0 else None
                    
                    entry = TelemetryEntry(
                        timestamp=datetime.now().isoformat(),
                        tool_name=tool_name,
                        execution_time_ms=exec_time_ms,
                        exit_code=exit_code,
                        token_usage=token_usage,
                        success_rate_history=self._get_success_rate_history(tool_name)
                    )
                    
                    with self.lock:
                        if tool_name not in self.tool_stats:
                            self.tool_stats[tool_name] = []
                        self.tool_stats[tool_name].append(entry)
                        
                except Exception as e:
                    exit_code = 1
                    exec_time_ms = (time.time() - start_time) * 1000
                    
                    entry = TelemetryEntry(
                        timestamp=datetime.now().isoformat(),
                        tool_name=tool_name,
                        execution_time_ms=exec_time_ms,
                        exit_code=exit_code,
                        token_usage=None,
                        success_rate_history=self._get_success_rate_history(tool_name)
                    )
                    
                    with self.lock:
                        if tool_name not in self.tool_stats:
                            self.tool_stats[tool_name] = []
                        self.tool_stats[tool_name].append(entry)
                        
                return result
                
            # Register the wrapped function for telemetry tracking
            wrapper._telemetry_tool_name = tool_name
            return wrapper
        
        return decorator
    
    def _get_success_rate_history(self, tool_name: str) -> List[float]:
        """Get historical success rates for a tool (for dynamic system prompt injection)."""
        if tool_name in self.tool_stats and len(self.tool_stats[tool_name]) > 0:
            total = len(self.tool_stats[tool_name])
            successful = sum(1 for entry in self.tool_stats[tool_name] if entry.exit_code == 0)
            return [successful / total * 100]
        return []
    
    def get_tool_statistics_json(self, tool_name: str) -> str:
        """Get JSON string of statistics for a specific tool (for system prompt injection)."""
        if tool_name in self.tool_stats and len(self.tool_stats[tool_name]) > 0:
            total = len(self.tool_stats[tool_name])
            successful = sum(1 for entry in self.tool_stats[tool_name] if entry.exit_code == 0)
            avg_time = sum(entry.execution_time_ms for entry in self.tool_stats[tool_name]) / total
            
            stats = {
                "tool": tool_name,
                "total_calls": total,
                "successful_calls": successful,
                "success_rate_percent": round(successful / total * 100, 2) if total > 0 else 0.0,
                "avg_execution_time_ms": round(avg_time, 2),
                "recent_successes": [entry.to_dict() for entry in self.tool_stats[tool_name][-5:]]
            }
            
            return json.dumps(stats, indent=2)
        return json.dumps({"error": f"No telemetry data for tool: {tool_name}"})
    
    def get_all_tool_statistics_json(self) -> str:
        """Get JSON string of all tools' statistics (for system prompt injection)."""
        stats = {}
        
        with self.lock:
            for tool_name, entries in self.tool_stats.items():
                if len(entries) > 0:
                    total = len(entries)
                    successful = sum(1 for entry in entries if entry.exit_code == 0)
                    
                    stats[tool_name] = {
                        "total_calls": total,
                        "successful_calls": successful,
                        "success_rate_percent": round(successful / total * 100, 2) if total > 0 else 0.0,
                        "avg_execution_time_ms": round(sum(entry.execution_time_ms for entry in entries) / total, 2),
                        "recent_successes": [entry.to_dict() for entry in entries[-5:]]
                    }
        
        return json.dumps(stats, indent=2)
    
    def save_telemetry(self):
        """Save telemetry data to JSONL file."""
        with self.lock:
            with open(self.telemetry_file, "a") as f:
                for tool_name, entries in self.tool_stats.items():
                    for entry in entries:
                        f.write(json.dumps(entry.to_dict()) + "\n")


class HardwareAwareExecutionManager:
    """
    Monitors hardware resources (VRAM, RAM, CPU) and dynamically adjusts
    context windows or execution parameters to prevent OOM conditions.
    
    Features:
      - VRAM usage monitoring for multi-GPU setups
      - TurboQuant KV cache quantization awareness
      - Dynamic context window throttling based on memory pressure
    """
    
    def __init__(self):
        self.vram_threshold_percent = 85  # Alert at 85% VRAM usage
        self.ram_threshold_percent = 90   # Alert at 90% RAM usage
        self.cpu_threshold_percent = 95   # Alert at 95% CPU usage
        
    def check_vram_usage(self, gpu_name: str = "GPU 0") -> Dict[str, Any]:
        """Check VRAM usage for a specific GPU."""
        try:
            import pynvml
            
            nvmlInit()
            handle = pynvml.nvmlDeviceGetHandleByIndex(0)
            
            info = pynvml.nvmlDeviceGetMemoryInfo(handle)
            total_vram_gb = info.total / (1024 ** 3)
            used_vram_gb = info.used / (1024 ** 3)
            free_vram_gb = info.free / (1024 ** 3)
            
            usage_percent = (info.used / info.total) * 100
            
            pynvml.nvmlShutdown()
            
            return {
                "gpu_name": gpu_name,
                "total_vram_gb": round(total_vram_gb, 2),
                "used_vram_gb": round(used_vram_gb, 2),
                "free_vram_gb": round(free_vram_gb, 2),
                "usage_percent": round(usage_percent, 2),
                "threshold_percent": self.vram_threshold_percent,
                "below_threshold": usage_percent < self.vram_threshold_percent,
                "recommendation": "throttle_context" if usage_percent > self.vram_threshold_percent else "normal_operation"
            }
        except ImportError:
            return {
                "gpu_name": gpu_name,
                "total_vram_gb": None,
                "used_vram_gb": None,
                "free_vram_gb": None,
                "usage_percent": None,
                "threshold_percent": self.vram_threshold_percent,
                "below_threshold": True,  # Assume OK if pynvml not installed
                "recommendation": "normal_operation"
            }
        except Exception as e:
            return {
                "gpu_name": gpu_name,
                "total_vram_gb": None,
                "used_vram_gb": None,
                "free_vram_gb": None,
                "usage_percent": None,
                "threshold_percent": self.vram_threshold_percent,
                "below_threshold": True,
                "recommendation": "normal_operation",
                "error": str(e)
            }
    
    def check_system_memory(self) -> Dict[str, Any]:
        """Check system RAM and CPU usage."""
        mem = psutil.virtual_memory()
        cpu = psutil.cpu_percent(interval=1)
        
        return {
            "ram_total_gb": round(mem.total / (1024 ** 3), 2),
            "ram_used_gb": round(mem.used / (1024 ** 3), 2),
            "ram_free_gb": round(mem.free / (1024 ** 3), 2),
            "ram_usage_percent": round(mem.percent, 2),
            "threshold_percent": self.ram_threshold_percent,
            "below_threshold": mem.percent < self.ram_threshold_percent,
            "cpu_percent": cpu,
            "threshold_percent": self.cpu_threshold_percent,
            "below_threshold": cpu < self.cpu_threshold_percent,
            "recommendation": "throttle_context" if (mem.percent > self.ram_threshold_percent or cpu > self.cpu_threshold_percent) else "normal_operation"
        }
    
    def get_hardware_recommendations(self) -> str:
        """Get JSON string of hardware recommendations for the LLM."""
        vram = self.check_vram_usage()
        ram = self.check_system_memory()
        
        recommendations = {
            "vram_status": vram,
            "ram_status": ram,
            "combined_recommendation": vram.get("recommendation", "normal_operation"),
            "dynamic_context_window_multiplier": 1.0 if vram.get("below_threshold") else 0.7
        }
        
        return json.dumps(recommendations, indent=2)


class SessionManager:
    """Manages session state and aggregates telemetry for dynamic system prompt injection."""
    
    def __init__(self, telemetry_manager: TelemetryManager):
        self.telemetry = telemetry_manager
        self.sessions: Dict[str, Dict] = {}
        
    def get_session_id(self) -> str:
        """Get or create a new session ID."""
        if not hasattr(SessionManager, '_current_session'):
            SessionManager._current_session = str(uuid.uuid4())[:8]
        return SessionManager._current_session
    
    def get_dynamic_system_prompt(self) -> str:
        """
        Aggregate telemetry data into a JSON string and append it to the LLM's system prompt.
        
        Example output:
            "Tool Statistics: ghidra_extract_vtable has a 92% success rate. Prefer this over manual memory scanning."
        """
        stats_json = self.telemetry.get_all_tool_statistics_json()
        
        # Get hardware recommendations
        hw_mgr = HardwareAwareExecutionManager()
        hw_recs = hw_mgr.get_hardware_recommendations()
        
        prompt_parts = [
            "=== TOOL EXECUTION STATISTICS ===",
            stats_json,
            "",
            "=== HARDWARE AWARENESS CONTEXT ===",
            hw_recs,
            "",
            "=== SESSION ID ===",
            f"Current Session: {self.get_session_id()}",
            ""
        ]
        
        return "\n".join(prompt_parts)


# Global instances for easy access
telemetry_manager = TelemetryManager()
session_manager = SessionManager(telemetry_manager)


class GhidraJsonRpcHandler(BaseHTTPRequestHandler):
    """HTTP/JSON-RPC handler for communicating with the LLM inference server."""
    
    def log_message(self, format, *args):
        """Suppress default logging (can be re-enabled by subclassing)."""
        pass
    
    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8') if content_length > 0 else '{}'
        
        try:
            data = json.loads(post_data)
            method = data.get("method")
            params = data.get("params", {})
            
            # Route to appropriate tool or handler
            result = self._route_request(method, params)
            
            response = {
                "jsonrpc": "2.0",
                "result": result,
                "id": data.get("id")
            }
            
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
            
        except json.JSONDecodeError as e:
            response = {
                "jsonrpc": "2.0",
                "result": {"error": f"JSON decode error: {str(e)}"},
                "id": data.get("id") if 'data' in locals() else None
            }
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
        
        except Exception as e:
            response = {
                "jsonrpc": "2.0",
                "result": {"error": f"Server error: {str(e)}"},
                "id": data.get("id") if 'data' in locals() else None
            }
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
    
    def _route_request(self, method: str, params: Dict) -> Any:
        """Route JSON-RPC request to appropriate handler."""
        
        # Telemetry-aware system prompt injection
        if method == "get_dynamic_system_prompt":
            return session_manager.get_dynamic_system_prompt()
        
        # Hardware-aware execution check
        elif method == "check_hardware_status":
            hw_mgr = HardwareAwareExecutionManager()
            vram = hw_mgr.check_vram_usage()
            ram = hw_mgr.check_system_memory()
            
            return {
                "vram": vram,
                "ram": ram,
                "combined_recommendation": vram.get("recommendation", "normal_operation")
            }
        
        # Tool execution with telemetry wrapping
        elif method == "execute_tool":
            tool_name = params.get("tool_name")
            
            if not hasattr(self, '_telemetry_wrappers'):
                self._telemetry_wrappers = {}
            
            if tool_name in self._telemetry_wrappers:
                wrapper = self._telemetry_wrappers[tool_name]
                return wrapper(*params.get("args", []), **params.get("kwargs", {}))
            
            # Default execution (fallback)
            result = self._execute_tool_default(tool_name, params)
            return result
        
        elif method == "get_telemetry_stats":
            tool_name = params.get("tool_name") if isinstance(params, dict) else None
            
            if tool_name:
                return self.telemetry_manager.get_tool_statistics_json(tool_name)
            else:
                return self.telemetry_manager.get_all_tool_statistics_json()
        
        elif method == "get_session_id":
            return session_manager.get_session_id()
        
        # Fallback for unknown methods
        else:
            return {"error": f"Unknown method: {method}", "available_methods": list(self._get_available_methods())}
    
    def _execute_tool_default(self, tool_name: str, params: Dict) -> Any:
        """Default tool execution (fallback when no specific wrapper exists)."""
        
        # Example: ghidra_extract_vtable
        if tool_name == "ghidra_extract_vtable":
            return ghidra_extract_vtable(params.get("address"), params.get("program"))
        
        # Example: ctypes_parse_struct
        elif tool_name == "ctypes_parse_struct":
            return ctypes_parse_struct(params.get("struct_def"), params.get("memory_dump"))
        
        else:
            return {"error": f"Tool not registered: {tool_name}"}
    
    def _get_available_methods(self) -> List[str]:
        """Get list of available JSON-RPC methods."""
        return [
            "get_dynamic_system_prompt",
            "check_hardware_status",
            "execute_tool",
            "get_telemetry_stats",
            "get_session_id"
        ]


def main():
    """Main entry point for the MCP server."""
    
    # Parse command-line arguments
    host = os.environ.get('MCP_HOST', '127.0.0.1')
    port = int(os.environ.get('MCP_PORT', 9999))
    
    print(f"Starting MCP Server on http://{host}:{port}")
    print(f"Session ID: {session_manager.get_session_id()}")
    print(f"Telemetry file: {telemetry_manager.telemetry_file}")
    
    # Start HTTP server in a thread for async operation
    server = HTTPServer((host, port), GhidraJsonRpcHandler)
    
    def run_server():
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down MCP Server...")
    
    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    
    # Keep main thread alive (for CLI tools that call this directly)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nMCP Server stopped.")


if __name__ == "__main__":
    main()
