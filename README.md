# Cognitive Firewall Aperture (CFA)

An agent proposal or approval is not itself proof of execution authority. CFA studies **authorization at the final effect boundary** and evidence that survives failure.

CFA explores exact operation binding, one-use authorization, replay prevention, durable work admission, encrypted tool arguments, and observation-responsive revocation. The main branch contains the earlier prototype; the linked research branches contain the newer experiments. This is not a production security control.

## Start here: native NVIDIA NeMo Relay integration

**[Reproduce the current mandatory anchored sealed experiment](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/8f36021b45095ecf48515c4d785889c30015b1a3/experiments/native-nemo-relay-cognitive-security-pilot)**.

The fixture uses native NeMo Relay 1.0.1, the published CFA authority implementation, AES-256-GCM envelopes, and a synthetic SQLite receiver. Its final-effect callback checks the actual invocation against the original authority. A separately retained admission store prevents a second receiver invocation after selected local database restorations. The latest protected mode requires the pinned anchor and denies ordinary downgrade paths.

| Experiment (immutable source) | Evidence |
| --- | --- |
| [Mandatory anchored sealed identity](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/8f36021b45095ecf48515c4d785889c30015b1a3/experiments/native-nemo-relay-cognitive-security-pilot) | 33/33 author focused tests; independent 186/186 full native regression on the same Windows PC. |
| [Retained work-admission fence](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/5f4611bf48c6234b4155aefa80f768772023ad97/experiments/native-nemo-relay-cognitive-security-pilot) | 170/170 tests passed by the author and independently reproduced on the same Windows PC. |
| [Live-epoch nonce continuity](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/fba1ca482b856dd6b1dde2b264fad65250ed0355/experiments/native-nemo-relay-cognitive-security-pilot) | 153/153 tests passed in both runs; restored owner counter detected before another cipher invocation. |
| [Observation-responsive revocation and key rotation](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/42b16fa5759434a1147b119277be8c960c3107d4/experiments/native-nemo-relay-cognitive-security-pilot) | 138/138 tests passed in both runs; five paired synthetic episodes retained legitimate effects while blocking stale grants. |

The [reproduction instructions](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/8f36021b45095ecf48515c4d785889c30015b1a3/experiments/native-nemo-relay-cognitive-security-pilot#reproduce-on-windows-x64) pin native dependencies and include the complete test command. No real payment, external model, provider or production service is involved.

**Limits:** Anchored enforcement is mandatory only in the new explicitly provisioned protected mode, not all modes; the earlier 170-test fixture was opt-in. It assumes intact separately retained storage and trusted local configuration. No RiskOwner integration or store migration. It does not establish protection against a compromised host, joint rollback, or general distributed exactly-once execution. The original five-episode comparison is a controlled synthetic benchmark, not evidence of real-world attack economics. No NVIDIA endorsement or upstream integration is claimed.

## Installable research alpha

[Read the installed-wheel verification](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/blob/f7ee30e4223761eed45f860d741236e6dc3cbc4a/experiments/mcp_effect_boundary/VERIFICATION.md). The local v0.1.0a1 package was tested with the official MCP TypeScript SDK: a child process disconnected after a synthetic receiver commit, and a fresh process recovered the original receipt without repeating the effect. This is same-host research, not remote authentication or production assurance.

## Earlier work

- [Threat model](docs/threat_model.md), [architecture](docs/architecture.md), and [demo outputs](docs/demo_outputs.md). The graph examples and utility are in `claim_graph.py`; run `python -B demo_domain_mismatch.py` for a local fixture.
- [CF-KYA Refund Sandbox](https://github.com/PetitLapinLabs/cf-kya-refund-sandbox): a smaller approval and recovery example.
- [Dynamic Key Broker](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/dynamic-key-broker-pilot/experiments/dynamic-key-broker): synthetic AES-GCM encryption, one-use decrypt permits, revocation, rotation and bounded per-key usage. 39 local tests passed; no production key management or authentication integration.
- [Verification Policy Audit](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/verify-policy-audit-pilot): separates a pure final advisory decision from research estimates; Tests and limitations are documented on the audit branch. Main runtime unchanged.

[Prior README history](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/commits/main/README.md) · [Petit Lapin Labs research index](https://petitlapinlabs.github.io/)
