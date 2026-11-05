#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sandbox Runner for jix Architecture - Short-Term Reflection & Correction Loop

WARNING: despite the name this is NOT a security sandbox. It runs the script with the same Python and the same rights
as the caller (no isolation of files, network or processes). Only ever feed it code you wrote or reviewed, and do not
expose execute_sandbox to a client you do not trust. Nothing in Jix calls this module yet.

This module provides an asynchronous execution sandbox that routes PyGhidra scripts
and C snippets to a safe execution environment, captures stdout/stderr/exit codes,
and implements error routing with re-prompting.

Features:
  - Async execution without blocking the MCP server loop
  - Captures stdout, stderr, and exit codes for all executions
  - Error routing & re-prompting (max 3 internal retry loops)
  - Success logging to session_log.jsonl file

Usage:
    from bridge.sandbox_runner import SandboxRunner
    
    runner = SandboxRunner()
    
    # Execute a PyGhidra script
    result = await runner.execute_async("ghidra_script.py", {
        "address": 0x1234,
        "program": ghidra_program
    })
    
    if result["success"]:
        print(result["stdout"])
    else:
        print(f"Error: {result['stderr']}")
"""

import asyncio
import json
import os
import sys
import subprocess
import tempfile
from typing import Any, Dict, Optional
from dataclasses import dataclass, asdict
from datetime import datetime


@dataclass
class ExecutionResult:
    """Result of a sandbox execution."""
    success: bool
    stdout: str
    stderr: str
    exit_code: int
    execution_time_ms: float
    session_id: str
    attempt_number: int
    
    def to_dict(self):
        return asdict(self)


class SandboxRunner:
    """
    Async sandbox runner for executing PyGhidra scripts and C snippets.
    
    Features:
      - Asynchronous execution without blocking the MCP server loop
      - Captures stdout, stderr, and exit codes
      - Error routing & re-prompting (max 3 internal retry loops)
      - Success logging to session_log.jsonl file
    """
    
    def __init__(self, data_dir: str = "memory", max_retries: int = 3):
        self.data_dir = data_dir
        self.max_retries = max_retries
        self.session_id = f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.log_file = os.path.join(data_dir, "session_log.jsonl")
        
    async def execute_async(self, script_path: str, params: Dict[str, Any], 
                           timeout_seconds: int = 30) -> ExecutionResult:
        """
        Execute a PyGhidra or C script asynchronously.
        
        Args:
            script_path: Path to the Python/C script to execute
            params: Parameters to pass to the script (as JSON string or dict)
            timeout_seconds: Maximum execution time in seconds
        
        Returns:
            ExecutionResult with stdout, stderr, exit_code, and success flag
        """
        
        # Convert params to JSON if it's a dict
        param_json = json.dumps(params) if isinstance(params, dict) else params
        
        try:
            # Create temporary file for the script (if not already a file)
            temp_script_path = None
            created_path = None  # the temporary file's path, so it can be deleted afterwards
            
            if not os.path.exists(script_path):
                # Create a temporary Python file with the script content
                os.makedirs(self.data_dir, exist_ok=True)
                temp_script_path = tempfile.NamedTemporaryFile(
                    mode='w', suffix='.py', dir=self.data_dir, delete=False, encoding='utf-8'
                )
                created_path = temp_script_path.name
                
                try:
                    temp_script_path.write("import json\n")
                    
                    # Add parameter handling
                    # The script reads its parameters from PARAMS. (A bare JSON line would be an unused expression, and
                    # true/false/null would not even parse as Python.)
                    temp_script_path.write(f"PARAMS = json.loads({json.dumps(param_json or '{}')})\n\n")
                    
                    # Read the script content (if it's a string, assume it's code)
                    if isinstance(script_path, str) and not os.path.exists(script_path):
                        # This is code to execute directly
                        temp_script_path.write(script_path)
                    else:
                        # This is a file path
                        with open(script_path, 'r') as f:
                            content = f.read()
                            temp_script_path.write(content)
                    
                    temp_script_path.flush()
                    temp_script_path.close()
                except Exception as e:
                    try:
                        temp_script_path.close()
                        os.unlink(created_path)
                    except OSError:
                        pass
                    return ExecutionResult(
                        success=False,
                        stdout="",
                        stderr=f"Failed to create temporary script: {str(e)}",
                        exit_code=1,
                        execution_time_ms=0.0,
                        session_id=self.session_id,
                        attempt_number=1
                    )
            else:
                temp_script_path = script_path
            
            # Execute the script asynchronously
            start_time = datetime.now()
            
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                created_path or temp_script_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout_seconds
                )
                
                execution_time_ms = (datetime.now() - start_time).total_seconds() * 1000
                
                # Decode output
                stdout_str = stdout.decode('utf-8', errors='replace') if stdout else ""
                stderr_str = stderr.decode('utf-8', errors='replace') if stderr else ""
                
                result = ExecutionResult(
                    success=process.returncode == 0,
                    stdout=stdout_str,
                    stderr=stderr_str,
                    exit_code=process.returncode,
                    execution_time_ms=execution_time_ms,
                    session_id=self.session_id,
                    attempt_number=1
                )
                
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                
                result = ExecutionResult(
                    success=False,
                    stdout="",
                    stderr=f"Execution timed out after {timeout_seconds} seconds",
                    exit_code=-1,  # -1 indicates timeout
                    execution_time_ms=(datetime.now() - start_time).total_seconds() * 1000,
                    session_id=self.session_id,
                    attempt_number=1
                )
            
            finally:
                # Clean up temporary file if created
                if created_path:
                    try:
                        os.unlink(created_path)
                    except OSError:
                        pass
            
            return result
        
        except Exception as e:
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=f"Unexpected error: {str(e)}",
                exit_code=1,
                execution_time_ms=0.0,
                session_id=self.session_id,
                attempt_number=1
            )
    
    async def execute_with_retry(self, script_path: str, params: Dict[str, Any],
                                timeout_seconds: int = 30) -> ExecutionResult:
        """
        Execute a script with automatic retry on failure (max 3 attempts).
        
        Args:
            script_path: Path to the Python/C script to execute
            params: Parameters to pass to the script
            timeout_seconds: Maximum execution time per attempt in seconds
        
        Returns:
            ExecutionResult from the last successful attempt or final failure
        """
        
        for attempt in range(1, self.max_retries + 1):
            result = await self.execute_async(script_path, params, timeout_seconds)
            
            if result.success:
                # Success - log and return
                await self._log_success(result)
                return result
            
            # Failure - prepare for retry
            error_msg = f"Attempt {attempt}/{self.max_retries} failed: {result.stderr}"
            
            if attempt < self.max_retries:
                wait_time = 1.0 * (2 ** (attempt - 1))  # Exponential backoff
                print(f"[Sandbox] {error_msg}", file=sys.stderr)
                print(f"[Sandbox] Retrying in {wait_time:.1f}s...", file=sys.stderr)
                await asyncio.sleep(wait_time)
            else:
                # Final attempt failed
                print(f"[Sandbox] All {self.max_retries} attempts failed:", file=sys.stderr)
                print(f"[Sandbox] {result.stderr}", file=sys.stderr)
                
                # Generate re-prompt for the LLM
                re_prompt = self._generate_re_prompt(result, params)
                print(f"[Sandbox] Re-prompt:\n{re_prompt}", file=sys.stderr)
                
                await self._log_failure(result, error_msg)
        
        return result
    
    def _generate_re_prompt(self, result: ExecutionResult, params: Dict[str, Any]) -> str:
        """Generate an internal re-prompt for the LLM to fix the error."""
        
        # Extract key info from stderr
        error_trace = result.stderr[:500] if len(result.stderr) > 500 else result.stderr
        
        return f"""[SYSTEM]: Execution failed. Error trace: {error_trace}

Original Parameters: {json.dumps(params, indent=2)}

Provide only the corrected code block that fixes this issue.
Ensure the new code handles edge cases and includes proper error handling.
"""
    
    async def _log_success(self, result: ExecutionResult):
        """Log a successful execution to session_log.jsonl."""
        
        log_entry = {
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(),
            "status": "success",
            "stdout": result.stdout[:1000],  # Truncate for storage
            "stderr": result.stderr[:500] if len(result.stderr) > 500 else result.stderr,
            "exit_code": result.exit_code,
            "execution_time_ms": round(result.execution_time_ms, 2),
            "attempt_number": result.attempt_number
        }
        
        await self._append_to_log(log_entry)
    
    async def _log_failure(self, result: ExecutionResult, error_msg: str):
        """Log a failed execution to session_log.jsonl."""
        
        log_entry = {
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(),
            "status": "failure",
            "stdout": result.stdout[:1000],
            "stderr": result.stderr[:2000] if len(result.stderr) > 2000 else result.stderr,
            "exit_code": result.exit_code,
            "execution_time_ms": round(result.execution_time_ms, 2),
            "attempt_number": result.attempt_number,
            "error_message": error_msg[:500] if len(error_msg) > 500 else error_msg
        }
        
        await self._append_to_log(log_entry)
    
    async def _append_to_log(self, log_entry: Dict[str, Any]):
        """Append a log entry to session_log.jsonl."""
        
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        
        with open(self.log_file, "a") as f:
            f.write(json.dumps(log_entry) + "\n")


# Global singleton instance
sandbox_runner = SandboxRunner()


class AsyncJsonRpcHandler:
    """Async JSON-RPC handler for the MCP server."""
    
    def __init__(self, sandbox_runner: SandboxRunner):
        self.sandbox = sandbox_runner
    
    async def handle_request(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Handle a JSON-RPC request asynchronously."""
        
        if method == "execute_sandbox":
            # Execute a PyGhidra or C script in the sandbox
            script_path = params.get("script")
            execution_params = params.get("params", {})
            
            result = await self.sandbox.execute_with_retry(script_path, execution_params)
            
            return {
                "success": result.success,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_code": result.exit_code,
                "execution_time_ms": round(result.execution_time_ms, 2),
                "session_id": result.session_id,
                "attempt_number": result.attempt_number
            }
        
        elif method == "get_session_log":
            # Get the current session's log file path
            return {
                "log_file": self.sandbox.log_file,
                "session_id": self.sandbox.session_id
            }
        
        else:
            return {"error": f"Unknown async method: {method}"}


# Example usage and testing
if __name__ == "__main__":
    import asyncio
    
    print("Testing Sandbox Runner...")
    
    # Test 1: Execute a simple Python script
    async def test_simple_script():
        result = await sandbox_runner.execute_with_retry(
            """
import json

# Simple test script
print("Hello from sandbox!")

# Output JSON for C frontend parsing
result = {
    "status": "success",
    "message": "Sandbox execution complete",
    "params": PARAMS,
}
print(json.dumps(result))
            """,
            {"test": True}
        )
        
        print(f"\nResult: {result.stdout}")
    
    # Run the test
    asyncio.run(test_simple_script())
