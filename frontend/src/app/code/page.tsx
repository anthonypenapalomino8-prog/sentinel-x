import FindingsExplorer from "@/components/FindingsExplorer";

export default function Code() {
  return <FindingsExplorer title="Code security" category="sast,secret" subtitle="Static analysis (Bandit, Semgrep) and secret detection (Gitleaks). Secret values are never stored or shown."
    emptyHint="No code findings. Scan a repository with Bandit, Semgrep or Gitleaks." />;
}
