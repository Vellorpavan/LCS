"""Unit and differential tests for the optional Rattle/AnTT formal verification adapter."""

from lcs.verification.formal_adapter import (
    FULFILLMENT_GATE_SPEC,
    UPSTREAM_RATTLE_COMMIT,
    FormalVerificationAdapter,
    FormalVerificationStatus,
    differential_check_fulfillment_gate,
    evaluate_fulfillment_gate_model,
)


def test_disabled_by_default_returns_not_applicable():
    adapter = FormalVerificationAdapter()
    ev = adapter.verify(env={})
    assert ev.status == FormalVerificationStatus.NOT_APPLICABLE
    assert ev.enabled is False
    assert ev.bypasses_production_verification is False
    assert ev.toolchain_revision == UPSTREAM_RATTLE_COMMIT
    d = ev.to_dict()
    assert d["status"] == "NOT_APPLICABLE"
    assert len(d["spec_digest"]) == 64


def test_unsupported_platform_reports_gracefully_without_fabricating_proof():
    adapter = FormalVerificationAdapter(
        system_name="Darwin",
        machine_arch="arm64",
        which_fn=lambda _: None,
    )
    ev = adapter.verify(
        candidate_fn=evaluate_fulfillment_gate_model,
        env={"LCS_ENABLE_FORMAL_VERIFICATION": "1"},
    )
    assert ev.status == FormalVerificationStatus.UNSUPPORTED
    assert ev.differential_checked == 64
    assert ev.differential_passed == 64
    assert ev.counterexample is None
    assert "x86-64 linux" in (ev.reason or "").lower()
    assert ev.bypasses_production_verification is False


def test_invalid_implementation_is_rejected_with_counterexample():
    # Deliberately weakened gate that ignores sync_verified
    def buggy_gate(d, f, o, s, r, a):
        return bool(d and f and o and r and a)

    checked, passed, ce = differential_check_fulfillment_gate(buggy_gate)
    assert checked == 64
    assert passed == 63
    assert ce is not None
    assert ce["inputs"]["sync_verified"] is False
    assert ce["expected"] is False
    assert ce["actual"] is True

    adapter = FormalVerificationAdapter(system_name="Darwin", machine_arch="arm64")
    ev = adapter.verify(candidate_fn=buggy_gate, env={"LCS_ENABLE_FORMAL_VERIFICATION": "1"})
    assert ev.status == FormalVerificationStatus.PROOF_FAILED
    assert ev.counterexample is not None
    assert ev.bypasses_production_verification is False


def test_linux_x86_64_with_binaries_never_fabricates_proved_status():
    adapter = FormalVerificationAdapter(
        system_name="Linux",
        machine_arch="x86_64",
        which_fn=lambda name: f"/usr/local/bin/{name}",
    )
    ev = adapter.verify(
        candidate_fn=evaluate_fulfillment_gate_model,
        env={"LCS_ENABLE_FORMAL_VERIFICATION": "1"},
    )
    assert ev.status == FormalVerificationStatus.INCOMPLETE
    assert ev.status != FormalVerificationStatus.PROVED
    assert ev.bypasses_production_verification is False
    assert ev.spec_digest == FULFILLMENT_GATE_SPEC.digest()
