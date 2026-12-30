"""Shared synthetic owner inputs and exact validation rules."""

import re
from dataclasses import dataclass

_NAME = r'^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$'


def _identifier(value: str) -> str:
    if type(value) is not str or re.fullmatch(_NAME, value) is None:
        raise ValueError('Expected a 1–128 character ASCII identifier')
    return value


@dataclass(frozen=True, slots=True)
class AdvisoryFacts:
    actor_identity_ok: bool
    approval_token_present: bool
    solvency_ok: bool
    reputation_tier: str

    def __post_init__(self) -> None:
        for flag in (self.actor_identity_ok, self.approval_token_present,
                     self.solvency_ok):
            if type(flag) is not bool:
                raise TypeError('Advisory flags must be exact booleans')
        _identifier(self.reputation_tier)


def _draft_text(value: str) -> str:
    if (type(value) is not str or not 1 <= len(value) <= 256
            or not value.strip() or re.fullmatch(r'[ -~]+', value) is None):
        raise ValueError('Expected nonblank printable ASCII text')
    return value
