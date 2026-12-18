"""Equivalence catalogue between Checkov and Trivy IaC rules, used for cross-scanner deduplication.

Every pair below was derived by comparing the REAL output of both tools on the intentionally insecure samples and checking
that the rule titles describe the same condition. Only one-to-one semantic matches are listed; anything unmapped stays separate
(a missed merge is harmless duplicate noise, a wrong merge would hide a real finding)."""

_PAIRS: dict[str, tuple[str, ...]] = {
    "docker-healthcheck": ("CKV_DOCKER_2", "DS-0026"),
    "docker-non-root-user": ("CKV_DOCKER_3", "DS-0002"),
    "docker-latest-tag": ("CKV_DOCKER_7", "DS-0001"),
    "docker-add-instead-of-copy": ("CKV_DOCKER_4", "DS-0005"),
    "docker-expose-ssh": ("CKV_DOCKER_1", "DS-0004"),
    "k8s-host-network": ("CKV_K8S_19", "KSV-0009"),
    "k8s-privileged": ("CKV_K8S_16", "KSV-0017"),
    "k8s-privilege-escalation": ("CKV_K8S_20", "KSV-0001"),
    "k8s-readonly-rootfs": ("CKV_K8S_22", "KSV-0014"),
    "k8s-latest-tag": ("CKV_K8S_14", "KSV-0013"),
    "k8s-cpu-requests": ("CKV_K8S_10", "KSV-0015"),
    "k8s-memory-requests": ("CKV_K8S_12", "KSV-0016"),
    "k8s-cpu-limits": ("CKV_K8S_11", "KSV-0011"),
    "k8s-memory-limits": ("CKV_K8S_13", "KSV-0018"),
    "k8s-default-namespace": ("CKV_K8S_21", "KSV-0110"),
    "k8s-high-uid": ("CKV_K8S_40", "KSV-0020"),
    "k8s-seccomp": ("CKV_K8S_31", "KSV-0030"),
}
CANONICAL: dict[str, str] = {rid: key for key, ids in _PAIRS.items() for rid in ids}


def canonical_rule(rule_id: str) -> str | None:
    rid = rule_id[4:] if rule_id.startswith("AVD-") else rule_id  # Trivy reports AVD-DS-0002 and DS-0002 interchangeably
    return CANONICAL.get(rid)
