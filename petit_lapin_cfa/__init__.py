"""Cognitive Firewall Aperture synthetic governance and recovery pilot."""

from importlib import import_module

from .intent_classification import IntentClass, classify_intent
from .runtime_governance import GovernanceDecision, RuntimeState, evaluate_runtime_governance
from .policy_snapshot import AdvisoryEvaluation, PolicyError, PolicySnapshot, evaluate_advisory
from .policy_activation import ActivationError, Head, Pin, PolicyStore, make_head

_LAZY_EXPORTS = {
    'AdvisoryFacts': '_contracts',
    'AdvisoryProposal': 'cfa_langchain_tool',
    'build_advisory_tool': 'cfa_langchain_tool',
    'SyntheticDispatch': 'cfa_atomic_dispatch',
    'EffectDispatch': 'cfa_effect_reconciliation',
    'SyntheticReceiver': 'cfa_effect_reconciliation',
    'CheckpointRecovery': 'cfa_checkpoint_recovery',
    'ReconciliationRequired': 'cfa_checkpoint_recovery',
}

__all__ = [
    'IntentClass', 'classify_intent',
    'GovernanceDecision', 'RuntimeState', 'evaluate_runtime_governance',
    'AdvisoryEvaluation', 'PolicyError', 'PolicySnapshot', 'evaluate_advisory',
    'ActivationError', 'Head', 'Pin', 'PolicyStore', 'make_head',
    *_LAZY_EXPORTS,
]


def __getattr__(name: str):
    """Keep core source-checkout imports usable without the SDK installed."""
    if name not in _LAZY_EXPORTS:
        raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
    module = import_module('.' + _LAZY_EXPORTS[name], __name__)
    value = getattr(module, name)
    globals()[name] = value
    return value
