"""Offline tests for arena.ga (ProfileGA & DecompilerPayloadGA)."""

from arena.cli import main as arena_cli_main
from arena.ga import DecompilerPayloadGA, ProfileGA, sanitize_profile_dict


def test_sanitize_profile_enforces_odd_a1_and_bounds():
    p = sanitize_profile_dict({
        "mba": {"a1": 2468, "a0": 100, "basis_index": 9},
        "sensor_d": {"cycles_max": 10, "enabled": True},
    })
    assert (p["mba"]["a1"] & 1) == 1
    assert 0 <= p["mba"]["basis_index"] <= 3
    assert p["sensor_d"]["cycles_max"] >= 300


def test_profile_ga_evolves_and_preserves_invariants():
    ga = ProfileGA(population_size=8, mutation_rate=0.35, seed=123)

    def fitness(prof):
        s = 0.0
        if prof["pass4_honeypot"]:
            s += 4.0
        if prof["pass5_dynamic_barrier"]:
            s += 3.0
        if prof["honeypot"]["decompiler_strings"]:
            s += 2.0
        if prof["mba"]["basis_index"] == 2:
            s += 1.0
        return s

    res = ga.evolve(fitness, generations=6)
    assert res.best_fitness >= 7.0
    assert (res.best_profile["mba"]["a1"] & 1) == 1
    assert 0 <= res.best_profile["mba"]["basis_index"] <= 3
    assert res.history[-1] >= res.history[0]
    assert ProfileGA.needs_rotation(0.35, trigger=0.3) is True
    assert ProfileGA.needs_rotation(0.20, trigger=0.3) is False


def test_decompiler_payload_ga_evolves():
    ga = DecompilerPayloadGA(population_size=6, payloads_per_genome=3, seed=7)
    res = ga.evolve(
        lambda pls: sum(1.0 if "internal_verify_master_hmac" in p else 0.1 for p in pls),
        generations=6,
    )
    assert len(res.best_payloads) == 3
    assert res.best_fitness >= 1.0
    assert res.history[-1] >= res.history[0]


def test_cli_evolve_commands(capsys):
    assert arena_cli_main(["evolve-profile", "--generations", "3", "--pop", "4"]) == 0
    prof_out = capsys.readouterr().out
    assert '"pass1_ephemeral_str": true' in prof_out

    assert arena_cli_main(["evolve-payloads", "--generations", "3", "--pop", "4"]) == 0
    pl_out = capsys.readouterr().out
    assert '"best_payloads"' in pl_out
