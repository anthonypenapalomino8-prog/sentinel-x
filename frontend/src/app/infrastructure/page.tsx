import FindingsExplorer from "@/components/FindingsExplorer";

export default function Infrastructure() {
  return <FindingsExplorer title="Infrastructure and containers" category="iac,surface" subtitle="Misconfigurations in Dockerfiles, Kubernetes manifests and Terraform (Checkov, Trivy) plus exposure observed by authorized attack-surface assessments."
    emptyHint="No infrastructure findings. Scan a repository containing IaC files, or assess an authorized domain." />;
}
