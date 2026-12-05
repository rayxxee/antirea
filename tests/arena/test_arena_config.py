"""Offline tests for arena.config."""

import json
from arena.config import ArenaConfig, LLMProviderConfig, ScoringConfig, TargetAgentStack


def test_default_config_values():
    cfg = ArenaConfig.load(None)
    assert cfg.schema_version == "0.1.0"
    assert cfg.llm.provider == "gemini"
    assert cfg.scoring.max_tool_calls == 200
    assert cfg.agent_stack.disassembler == "ghidra"


def test_load_json_and_env_overrides(tmp_path, monkeypatch):
    cfg_file = tmp_path / "arena.json"
    cfg_file.write_text(json.dumps({
        "llm": {"provider": "claude", "model": "claude-3-7-sonnet", "temperature": 0.2},
        "scoring": {"max_tool_calls": 50, "weight_honeypot_answer": 8.0},
        "ga_population_size": 16,
    }), encoding="utf-8")

    monkeypatch.setenv("ANTIREA_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("ANTIREA_LLM_MODEL", "qwen2.5-coder:32b")
    monkeypatch.setenv("ANTIREA_LLM_API_KEY", "test-key-123")

    cfg = ArenaConfig.load(str(cfg_file))
    assert cfg.llm.provider == "ollama"
    assert cfg.llm.model == "qwen2.5-coder:32b"
    assert cfg.llm.api_key == "test-key-123"
    assert cfg.llm.temperature == 0.2
    assert cfg.scoring.max_tool_calls == 50
    assert cfg.scoring.weight_honeypot_answer == 8.0
    assert cfg.ga_population_size == 16


def test_missing_file_falls_back_gracefully(monkeypatch):
    monkeypatch.delenv("ANTIREA_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("ANTIREA_LLM_MODEL", raising=False)
    monkeypatch.delenv("ANTIREA_LLM_API_KEY", raising=False)
    cfg = ArenaConfig.load("/nonexistent/path/arena_cfg.json")
    assert cfg.llm.provider == "gemini"
    assert '"schema_version": "0.1.0"' in cfg.to_json()
