# Opt-in ML-DSA-65 risk observations

This local civilian synthetic fixture changes only risk observation signatures.
The default Ed25519 v1 path retains its original policy digest, canonical bytes,
signature format and sealed envelope AAD. Existing callers omit the profile.

Provision a fresh owner with trusted configuration and a pinned raw public key.

```python
owner = risk.RiskOwner.create(config, public_key=trusted_raw, profile=risk.ML_DSA_65)
```

The monitor builds an Observation with version 2 and
config_digest=risk.PQ_POLICY_DIGEST for the exact namespace and generation.
It signs risk.canonical_observation(sample, profile=risk.ML_DSA_65) with
PyCA MLDSA65PrivateKey.sign using the default context. Only the monitor
holds the private key. Pass sample and signature to owner.observe.

The fixed profile string `ML-DSA-65` enters both canonical JSON and the v2
policy hash. The owner requires a 1952-byte public key and 3309-byte signature
and uses native PyCA verification. Input cannot negotiate profiles. Unsupported
profiles, unavailable native support and mismatches have no fallback.

The risk_state row retains signed bytes, signature and body digest. The
cfa-risk-envelope-v2 authenticated data in sealed_envelope binds the profile,
policy digest and current observation digest to the grant. Admission checks
the current fresh low decision again. High risk retains bounded rotation and
quarantine. No score authorizes an action or replaces host approval.
Durable receipts retain their existing reconciliation format.

AES-256-GCM sealing and symmetric key handling remain unchanged. Pre-shared
symmetric keys remain in scope. There is no ML-KEM transport or key
establishment migration. Other credentials and signatures are unchanged.
This pilot is not quantum-safe, FIPS-certified or production-ready.
