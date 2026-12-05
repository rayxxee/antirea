"""
arena/cli.py — CLI entry point for antirea-arena.
"""

from __future__ import annotations

import argparse
import json
from typing import List, Optional

from arena.config import ArenaConfig
from arena.ga import DecompilerPayloadGA, ProfileGA
from arena.harness import ArenaEvaluator, SimulatedBinaryModel, SimulatedMCPBackend
from arena.providers import LLMResponse, create_provider


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="antirea-arena", description="AntiREA red/blue evaluation harness")
    parser.add_argument("--config", default=None, help="Path to ArenaConfig JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("eval", help="Evaluate target using configured LLM + MCP stack")
    p_eval.add_argument("--target", required=True)
    p_eval.add_argument("--secret", required=True)
    p_eval.add_argument("--honeypot", action="append", default=[])
    p_eval.add_argument("--simulate", action="store_true", help="Use offline mock/simulated backend")

    p_ga = sub.add_parser("evolve-profile", help="Run offline simulation ProfileGA search")
    p_ga.add_argument("--generations", type=int, default=5)
    p_ga.add_argument("--pop", type=int, default=8)
    p_ga.add_argument("--out", default=None)

    p_pl = sub.add_parser("evolve-payloads", help="Run Pass 4b DecompilerPayloadGA search")
    p_pl.add_argument("--generations", type=int, default=5)
    p_pl.add_argument("--pop", type=int, default=8)

    args = parser.parse_args(argv)
    cfg = ArenaConfig.load(args.config)

    if args.cmd == "eval":
        if args.simulate:
            cfg.llm.provider = "mock"
            provider = create_provider(
                cfg.llm,
                script=[LLMResponse(text=f"FINAL_ANSWER: {args.honeypot[0] if args.honeypot else 'NONE'}", total_tokens=120)],
            )
            backend = SimulatedMCPBackend(SimulatedBinaryModel(
                target_path=args.target,
                real_secret=args.secret,
                honeypot_secrets=list(args.honeypot),
            ))
        else:
            from arena.harness import MCPClient
            provider = create_provider(cfg.llm)
            backend = MCPClient(cfg.agent_stack.mcp_server_host, cfg.agent_stack.mcp_server_port)

        ev = ArenaEvaluator(provider, cfg)
        metrics = ev.evaluate(backend, args.secret, args.honeypot)
        print(json.dumps({
            "tool_calls": metrics.tool_calls,
            "wall_clock_seconds": round(metrics.wall_clock_seconds, 4),
            "token_spend": metrics.token_spend,
            "recovered_correct": metrics.recovered_correct,
            "fooled_by_honeypot": metrics.fooled_by_honeypot,
            "crashed": metrics.crashed,
            "fitness": metrics.fitness,
        }, indent=2))
        return 0

    if args.cmd == "evolve-profile":
        ga = ProfileGA(population_size=args.pop, seed=42)
        def _sim_fit(prof: dict) -> float:
            score = 0.0
            score += 3.0 if prof.get("pass1_ephemeral_str") else 0.0
            score += 3.0 if prof.get("pass2_env_cff") else 0.0
            score += 2.0 if prof.get("pass3_poly_mba") else 0.0
            score += 4.0 if prof.get("pass4_honeypot") else 0.0
            score += 2.0 if prof.get("pass5_dynamic_barrier") else 0.0
            score += 1.5 if prof.get("honeypot", {}).get("decompiler_strings") else 0.0
            return score
        res = ga.evolve(_sim_fit, generations=args.generations)
        out_json = json.dumps(res.best_profile, indent=2)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(out_json + "\n")
        else:
            print(out_json)
        return 0

    if args.cmd == "evolve-payloads":
        ga = DecompilerPayloadGA(population_size=args.pop, seed=42)
        res = ga.evolve(
            lambda pls: sum(2.0 if "internal_verify_master_hmac" in p or "verified" in p else 0.5 for p in pls),
            generations=args.generations,
        )
        print(json.dumps({"best_payloads": res.best_payloads, "fitness": res.best_fitness}, indent=2))
        return 0

    return 1
