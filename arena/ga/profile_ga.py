"""
arena/ga/profile_ga.py — Genetic algorithm optimizing MirageProfile parameters.
"""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


DEFAULT_PROFILE_GENOME: Dict[str, Any] = {
    "schema_version": "0.1.0",
    "profile_name": "evolved",
    "pass1_ephemeral_str": True,
    "pass2_env_cff": True,
    "pass3_poly_mba": True,
    "pass4_honeypot": True,
    "pass5_dynamic_barrier": False,
    "sensor_d": {"enabled": True, "cycles_max": 800},
    "mba": {
        "a1": 6364136223846793005,
        "a0": 1442695040888963407,
        "basis_index": 0,
    },
    "honeypot": {
        "enabled": True,
        "decompiler_strings": False,
        "cipher_seed": 0x1337C0DECAFEBABE,
        "decompiler_strings_payloads": [],
    },
}


def sanitize_profile_dict(profile: Dict[str, Any]) -> Dict[str, Any]:
    """Enforce profile invariants (odd mba.a1, basis_index in 0..3, positive cycles_max)."""
    p = copy.deepcopy(profile)
    mba = p.setdefault("mba", {})
    a1 = int(mba.get("a1", 6364136223846793005)) | 1
    mba["a1"] = a1 & ((1 << 64) - 1)
    mba["a0"] = int(mba.get("a0", 1442695040888963407)) & ((1 << 64) - 1)
    mba["basis_index"] = int(mba.get("basis_index", 0)) % 4

    sd = p.setdefault("sensor_d", {})
    sd["cycles_max"] = max(300, min(5000, int(sd.get("cycles_max", 1000))))
    sd["enabled"] = bool(sd.get("enabled", True))
    return p


@dataclass
class GAResult:
    """Outcome of a ProfileGA evolutionary run."""
    best_profile: Dict[str, Any]
    best_fitness: float
    history: List[float] = field(default_factory=list)


class ProfileGA:
    """Evolves MirageProfile genomes against a defender fitness callback."""

    def __init__(
        self,
        population_size: int = 12,
        mutation_rate: float = 0.25,
        crossover_rate: float = 0.7,
        seed: Optional[int] = None,
    ) -> None:
        self.population_size = max(2, population_size)
        self.mutation_rate = mutation_rate
        self.crossover_rate = crossover_rate
        self.rng = random.Random(seed)

    @staticmethod
    def needs_rotation(agent_success_rate: float, trigger: float = 0.3) -> bool:
        """Per §6.4: rising agent success rate triggers MBA/honeypot parameter rotation."""
        return agent_success_rate > trigger

    def random_individual(self) -> Dict[str, Any]:
        g = copy.deepcopy(DEFAULT_PROFILE_GENOME)
        g["pass4_honeypot"] = self.rng.choice([True, False])
        g["pass5_dynamic_barrier"] = self.rng.choice([True, False])
        g["sensor_d"]["cycles_max"] = self.rng.choice([400, 600, 800, 1000, 1500])
        g["mba"]["a1"] = (self.rng.getrandbits(64) | 1)
        g["mba"]["a0"] = self.rng.getrandbits(64)
        g["mba"]["basis_index"] = self.rng.randint(0, 3)
        g["honeypot"]["decompiler_strings"] = self.rng.choice([True, False])
        g["honeypot"]["cipher_seed"] = self.rng.getrandbits(64)
        return sanitize_profile_dict(g)

    def crossover(self, a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
        if self.rng.random() > self.crossover_rate:
            return sanitize_profile_dict(a)
        child = copy.deepcopy(a)
        for k in ("pass4_honeypot", "pass5_dynamic_barrier"):
            if self.rng.random() < 0.5:
                child[k] = b[k]
        if self.rng.random() < 0.5:
            child["mba"] = copy.deepcopy(b["mba"])
        if self.rng.random() < 0.5:
            child["sensor_d"] = copy.deepcopy(b["sensor_d"])
        if self.rng.random() < 0.5:
            child["honeypot"]["decompiler_strings"] = b["honeypot"]["decompiler_strings"]
            child["honeypot"]["cipher_seed"] = b["honeypot"]["cipher_seed"]
        return sanitize_profile_dict(child)

    def mutate(self, g: Dict[str, Any]) -> Dict[str, Any]:
        m = copy.deepcopy(g)
        if self.rng.random() < self.mutation_rate:
            m["pass4_honeypot"] = not m["pass4_honeypot"]
        if self.rng.random() < self.mutation_rate:
            m["pass5_dynamic_barrier"] = not m["pass5_dynamic_barrier"]
        if self.rng.random() < self.mutation_rate:
            m["mba"]["basis_index"] = self.rng.randint(0, 3)
        if self.rng.random() < self.mutation_rate:
            m["mba"]["a1"] = self.rng.getrandbits(64) | 1
            m["mba"]["a0"] = self.rng.getrandbits(64)
        if self.rng.random() < self.mutation_rate:
            m["sensor_d"]["cycles_max"] = max(300, m["sensor_d"]["cycles_max"] + self.rng.randint(-200, 200))
        if self.rng.random() < self.mutation_rate:
            m["honeypot"]["decompiler_strings"] = not m["honeypot"]["decompiler_strings"]
        return sanitize_profile_dict(m)

    def _tournament(self, scored: List[Tuple[float, Dict[str, Any]]], k: int = 3) -> Dict[str, Any]:
        picks = self.rng.sample(scored, min(k, len(scored)))
        picks.sort(key=lambda item: item[0], reverse=True)
        return picks[0][1]

    def evolve(
        self,
        fitness_fn: Callable[[Dict[str, Any]], float],
        generations: int = 10,
    ) -> GAResult:
        pop = [self.random_individual() for _ in range(self.population_size)]
        best_profile = pop[0]
        best_fitness = float("-inf")
        history: List[float] = []

        for _ in range(generations):
            scored = [(float(fitness_fn(ind)), ind) for ind in pop]
            scored.sort(key=lambda item: item[0], reverse=True)
            if scored[0][0] > best_fitness:
                best_fitness = scored[0][0]
                best_profile = copy.deepcopy(scored[0][1])
            history.append(best_fitness)

            # Elitism: preserve top individual
            next_pop = [copy.deepcopy(scored[0][1])]
            while len(next_pop) < self.population_size:
                p1 = self._tournament(scored)
                p2 = self._tournament(scored)
                child = self.mutate(self.crossover(p1, p2))
                next_pop.append(child)
            pop = next_pop

        return GAResult(
            best_profile=sanitize_profile_dict(best_profile),
            best_fitness=best_fitness,
            history=history,
        )
