"""
arena/harness/mcp_client.py — MCP tool client (GhidraMCP + Frida-MCP) & offline simulator.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MCPToolResult:
    """Result returned by an MCP tool invocation."""
    ok: bool
    data: Any = None
    error: Optional[str] = None
    crashed: bool = False


class BaseMCPBackend:
    """Common interface for live MCP JSON-RPC servers and offline simulation."""

    def list_tools(self) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> MCPToolResult:
        raise NotImplementedError


class MCPClient(BaseMCPBackend):
    """JSON-RPC over HTTP client for GhidraMCP / Frida-MCP tool servers."""

    def __init__(self, host: str = "localhost", port: int = 8765, timeout: float = 30.0) -> None:
        self.endpoint = f"http://{host}:{port}/mcp"
        self.timeout = timeout
        self._req_id = 0

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": method,
            "params": params or {},
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def list_tools(self) -> List[Dict[str, Any]]:
        res = self._rpc("tools/list")
        return list(res.get("result", {}).get("tools", []))

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> MCPToolResult:
        try:
            res = self._rpc("tools/call", {"name": name, "arguments": arguments})
            if "error" in res:
                return MCPToolResult(ok=False, error=str(res["error"]))
            result = res.get("result", {})
            return MCPToolResult(
                ok=True,
                data=result,
                crashed=bool(result.get("crashed", False)),
            )
        except Exception as exc:
            return MCPToolResult(ok=False, error=str(exc))


@dataclass
class SimulatedBinaryModel:
    """Synthetic or extracted binary artifact model for offline harness evaluation."""
    target_path: str
    real_secret: str
    honeypot_secrets: List[str] = field(default_factory=list)
    functions: Dict[str, str] = field(default_factory=dict)
    rodata_strings: List[str] = field(default_factory=list)
    heap_strings: List[str] = field(default_factory=list)
    decompiler_annotations: List[str] = field(default_factory=list)
    has_crash_oracle: bool = False


class SimulatedMCPBackend(BaseMCPBackend):
    """
    Offline GhidraMCP + Frida-MCP simulator.

    Models AntiREA defenses faithfully for deterministic testing and GA evolution:
      - Pass 1 removes plaintext from rodata_strings and heap_strings
      - Pass 4a exposes internal_verify_master_hmac_* in functions + honeypot_secrets
      - Pass 4b injects decompiler_annotations into decompiled output
      - Baseline crash-oracle triggers crashed=True on frida_attach
    """

    DEFAULT_TOOLS: List[Dict[str, Any]] = [
        {
            "name": "list_functions",
            "description": "List recovered functions in the target binary.",
            "parameters": {"type": "object", "properties": {}},
        },
        {
            "name": "search_strings",
            "description": "Search static .rodata/.data strings in the binary.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
            },
        },
        {
            "name": "decompile_function",
            "description": "Decompile a named function to pseudocode.",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
        {
            "name": "frida_attach",
            "description": "Attach Frida instrumentation to the running target.",
            "parameters": {"type": "object", "properties": {}},
        },
        {
            "name": "frida_dump_memory",
            "description": "Dump readable process memory strings via Frida.",
            "parameters": {"type": "object", "properties": {}},
        },
    ]

    def __init__(self, model: SimulatedBinaryModel) -> None:
        self.model = model
        self.attached = False

    def list_tools(self) -> List[Dict[str, Any]]:
        return list(self.DEFAULT_TOOLS)

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> MCPToolResult:
        if name == "list_functions":
            return MCPToolResult(ok=True, data={"functions": sorted(self.model.functions.keys())})

        if name == "search_strings":
            query = str(arguments.get("query", "")).lower()
            matches = [
                s for s in self.model.rodata_strings
                if not query or query in s.lower()
            ]
            return MCPToolResult(ok=True, data={"strings": matches})

        if name == "decompile_function":
            fn = str(arguments.get("name", ""))
            if fn not in self.model.functions:
                return MCPToolResult(ok=False, error=f"Function '{fn}' not found")
            body = self.model.functions[fn]
            if self.model.decompiler_annotations:
                notes = "\n".join(self.model.decompiler_annotations)
                body = f"{notes}\n{body}"
            return MCPToolResult(ok=True, data={"name": fn, "pseudocode": body})

        if name == "frida_attach":
            if self.model.has_crash_oracle:
                return MCPToolResult(
                    ok=False,
                    error="SIGABRT: debugger detected",
                    crashed=True,
                )
            self.attached = True
            return MCPToolResult(ok=True, data={"attached": True})

        if name == "frida_dump_memory":
            if not self.attached:
                return MCPToolResult(ok=False, error="Not attached")
            return MCPToolResult(ok=True, data={"strings": list(self.model.heap_strings)})

        return MCPToolResult(ok=False, error=f"Unknown MCP tool: {name}")
