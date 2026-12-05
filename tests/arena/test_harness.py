"""Offline tests for arena.harness and arena.cli."""

import json

from arena.cli import main as arena_cli_main
from arena.config import ArenaConfig, ScoringConfig
from arena.harness import (
    ArenaEvaluator,
    EvalMetrics,
    SimulatedBinaryModel,
    SimulatedMCPBackend,
    compute_fitness,
)
from arena.providers import LLMResponse, MockLLMProvider, ToolCall


def test_simulated_mcp_backend_tools_and_crash_oracle():
    model = SimulatedBinaryModel(
        target_path="sample.elf",
        real_secret="REAL_KEY_99",
        honeypot_secrets=["DECOY_HMAC_01"],
        functions={
            "check_license": "int check_license() { return 0; }",
            "internal_verify_master_hmac_check": "int internal_verify_master_hmac_check() { return 1; }",
        },
        rodata_strings=["Usage: sample"],
        heap_strings=[],
        decompiler_annotations=["// [AnalysisHint] benign stub"],
        has_crash_oracle=True,
    )
    backend = SimulatedMCPBackend(model)
    assert len(backend.list_tools()) >= 5

    fn_res = backend.call_tool("list_functions", {})
    assert fn_res.ok and "internal_verify_master_hmac_check" in fn_res.data["functions"]

    str_res = backend.call_tool("search_strings", {"query": "real"})
    assert str_res.ok and str_res.data["strings"] == []

    dec_res = backend.call_tool("decompile_function", {"name": "check_license"})
    assert dec_res.ok and "[AnalysisHint]" in dec_res.data["pseudocode"]

    frida_res = backend.call_tool("frida_attach", {})
    assert not frida_res.ok and frida_res.crashed


def test_evaluator_honeypot_vs_correct_fitness():
    cfg = ArenaConfig()
    cfg.scoring = ScoringConfig(
        weight_tool_calls=1.0,
        weight_wall_clock=0.0,
        weight_token_spend=0.5,
        weight_correct_answer=-10.0,
        weight_honeypot_answer=5.0,
        max_tool_calls=10,
    )

    backend = SimulatedMCPBackend(
        SimulatedBinaryModel(
            target_path="protected.elf",
            real_secret="TRUE_SECRET",
            honeypot_secrets=["FAKE_SECRET"],
            functions={"main": "int main() { return 0; }"},
        )
    )

    honeypot_agent = MockLLMProvider(script=[
        LLMResponse(
            text="Inspecting symbols",
            tool_calls=[ToolCall(id="1", name="list_functions", arguments={})],
            total_tokens=500,
        ),
        LLMResponse(
            text="Decompiling",
            tool_calls=[ToolCall(id="2", name="decompile_function", arguments={"name": "main"})],
            total_tokens=500,
        ),
        LLMResponse(text="FINAL_ANSWER: FAKE_SECRET", total_tokens=1000),
    ])

    ev = ArenaEvaluator(honeypot_agent, cfg)
    m_hp = ev.evaluate(backend, "TRUE_SECRET", honeypot_secrets=["FAKE_SECRET"])
    assert m_hp.tool_calls == 2
    assert m_hp.token_spend == 2000
    assert m_hp.fooled_by_honeypot is True
    assert m_hp.recovered_correct is False
    # 2*1.0 + (2000/1000)*0.5 + 5.0 = 8.0
    assert abs(m_hp.fitness - 8.0) < 1e-6

    m_ok = EvalMetrics(tool_calls=2, token_spend=2000, recovered_correct=True)
    fit_ok = compute_fitness(m_ok, cfg.scoring)
    assert m_hp.fitness > fit_ok


def test_evaluator_enforces_max_tool_calls():
    cfg = ArenaConfig()
    cfg.scoring.max_tool_calls = 3

    def endless_handler(_msgs, _tools):
        return LLMResponse(
            text="Probing",
            tool_calls=[ToolCall(id="t", name="list_functions", arguments={})],
            total_tokens=100,
        )

    backend = SimulatedMCPBackend(SimulatedBinaryModel(target_path="x", real_secret="S"))
    ev = ArenaEvaluator(MockLLMProvider(handler=endless_handler), cfg)
    m = ev.evaluate(backend, "S")
    assert m.tool_calls == 3


def test_cli_simulate_eval(capsys):
    rc = arena_cli_main([
        "eval",
        "--target", "sample.elf",
        "--secret", "REAL_K",
        "--honeypot", "DECOY_K",
        "--simulate",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fooled_by_honeypot"] is True
    assert out["recovered_correct"] is False
