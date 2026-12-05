"""arena/harness — Target process management, MCP client, and evaluation scoring."""

from arena.harness.evaluator import ArenaEvaluator, EvalMetrics, compute_fitness
from arena.harness.mcp_client import (
    BaseMCPBackend,
    MCPClient,
    MCPToolResult,
    SimulatedBinaryModel,
    SimulatedMCPBackend,
)

__all__ = [
    "ArenaEvaluator",
    "EvalMetrics",
    "compute_fitness",
    "BaseMCPBackend",
    "MCPClient",
    "MCPToolResult",
    "SimulatedBinaryModel",
    "SimulatedMCPBackend",
]
