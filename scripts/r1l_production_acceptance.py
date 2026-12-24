"""Reserved alternate owner-local evidence route; disabled pending actual approval.

This module must never convert an owner-local diagnostic into hosted v1 evidence.
No runtime environment variable, manifest field or passed-in policy can enable it.
A future reviewed controller change must authenticate the detached approved policy,
machine-verifier enrollment and receipt, exact candidate and issuer provenance,
privacy/authority decisions, and full technical gates before accepting this route.
"""
R1L_PRODUCTION_FORMAT = "clasflo-production-schema-evidence/r1l-v2"
R1L_DISABLED_MESSAGE = (
    "R1-L owner-local production evidence acceptance is disabled; "
    "a separately approved authority, policy, verifier enrollment and "
    "authenticated compact receipt are required"
)
R1L_FORBIDDEN_FORMATS = frozenset({
    R1L_PRODUCTION_FORMAT,
    "clasflo-r1-l-local-result/diagnostic-v1",
    "clasflo-r1-l-challenge/diagnostic-v1",
    "clasflo-r1-l-owner-governance-policy/PROPOSAL-v1",
    "clasflo-r1-l-machine-verifier-receipt/PROPOSAL-v1",
    "clasflo-r1-l-owner-governance-proposal-check/v1",
    "clasflo-r1-l-acceptance-policy/PROPOSAL-v1",
    "clasflo-r1-l-acceptance-receipt/PROPOSAL-v1",
    "clasflo-r1-l-acceptance-proposal-check/v1",
    "clasflo-r1-l-retained-verification-record/v1",
    "clasflo-r1-l-retained-consumption-commitment/PROPOSAL-v1",
    "clasflo-r1-l-verifier-enrollment/PROPOSAL-v1",
})

def reject_disabled_r1l_evidence(evidence):
    """Reject known R1-L shapes; leave hosted and unknown formats untouched.

    Existing production_evidence.py exact schema validation still governs all
    other data. No signature bypass, normalization or evidence reinterpretation.
    """
    if isinstance(evidence, dict):
        kind = evidence.get("format")
        if isinstance(kind, str) and kind in R1L_FORBIDDEN_FORMATS:
            raise ValueError(R1L_DISABLED_MESSAGE)
