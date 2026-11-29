"""Call, token and cost caps for opt-in live LLM calls (DESIGN.md §12.1).

Every cap is checked *before* a call, using an upper bound for the input
(UTF-8 bytes of system + prompt: a byte-level BPE token covers at least
one byte, so tokens <= bytes; review m7) and the request's ``max_tokens``
for the output. Actual usage is added after the call. A call that could
cross any cap is refused with ``BudgetExceeded``; the run stops instead of
overspending. Every HTTP attempt counts against ``max_calls``, including
failed ones (their token usage is unknown and recorded as 0; whether a
failed attempt is billed was not verified).

Caps are cumulative: a provider starts from the usage already recorded in
its cache file (all earlier runs), and ``TotalBudget`` caps the USD spent
by all LLM mappers of one run together (review m2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class BudgetExceeded(RuntimeError):
    pass


REQUIRED = ("max_calls", "max_input_tokens", "max_output_tokens", "max_usd")


@dataclass
class Budget:
    max_calls: int
    max_input_tokens: int
    max_output_tokens: int
    max_usd: float
    input_usd_per_mtok: float
    output_usd_per_mtok: float
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    usd: float = 0.0
    refused: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_config(cls, budget: dict[str, Any] | None, prices: dict[str, Any] | None) -> Budget:
        missing = [k for k in REQUIRED if not budget or budget.get(k) is None]
        if missing:
            raise ValueError(f"live LLM calls need budget caps: missing {missing}")
        if not prices or prices.get("input_usd_per_mtok") is None or prices.get("output_usd_per_mtok") is None:
            raise ValueError("live LLM calls need prices: input_usd_per_mtok and output_usd_per_mtok")
        return cls(
            max_calls=int(budget["max_calls"]),
            max_input_tokens=int(budget["max_input_tokens"]),
            max_output_tokens=int(budget["max_output_tokens"]),
            max_usd=float(budget["max_usd"]),
            input_usd_per_mtok=float(prices["input_usd_per_mtok"]),
            output_usd_per_mtok=float(prices["output_usd_per_mtok"]),
        )

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return tokens_in * self.input_usd_per_mtok / 1e6 + tokens_out * self.output_usd_per_mtok / 1e6

    @staticmethod
    def estimate_input(text: str) -> int:
        return len(text.encode("utf-8"))

    def check(self, text: str, max_tokens: int) -> None:
        est_in = self.estimate_input(text)
        reasons = []
        if self.calls + 1 > self.max_calls:
            reasons.append(f"calls {self.calls + 1} > {self.max_calls}")
        if self.input_tokens + est_in > self.max_input_tokens:
            reasons.append(f"input tokens {self.input_tokens + est_in} > {self.max_input_tokens}")
        if self.output_tokens + max_tokens > self.max_output_tokens:
            reasons.append(f"output tokens {self.output_tokens + max_tokens} > {self.max_output_tokens}")
        projected = self.usd + self.cost(est_in, max_tokens)
        if projected > self.max_usd:
            reasons.append(f"cost ${projected:.4f} > ${self.max_usd:.2f}")
        if reasons:
            self.refused += 1
            raise BudgetExceeded("; ".join(reasons))

    def record(self, tokens_in: int, tokens_out: int) -> None:
        self.calls += 1
        self.input_tokens += tokens_in
        self.output_tokens += tokens_out
        self.usd += self.cost(tokens_in, tokens_out)

    def summary(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "usd": round(self.usd, 6),
            "refused": self.refused,
            "caps": {"max_calls": self.max_calls, "max_input_tokens": self.max_input_tokens, "max_output_tokens": self.max_output_tokens, "max_usd": self.max_usd},
        }


@dataclass
class TotalBudget:
    """USD cap shared by every live LLM mapper of one run."""

    max_usd: float
    usd: float = 0.0

    def check(self, projected_usd: float) -> None:
        if self.usd + projected_usd > self.max_usd:
            raise BudgetExceeded(f"run total ${self.usd + projected_usd:.4f} > ${self.max_usd:.2f}")

    def record(self, usd: float) -> None:
        self.usd += usd
