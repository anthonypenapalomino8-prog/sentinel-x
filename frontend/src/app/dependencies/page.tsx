import FindingsExplorer from "@/components/FindingsExplorer";

export default function Dependencies() {
  return <FindingsExplorer title="Dependencies" category="sca" subtitle="Vulnerable packages from pip-audit and npm audit. A vulnerable package is a potential exposure until its reachability is verified."
    emptyHint="No dependency findings. Scan a project that has requirements.txt or package-lock.json." />;
}
