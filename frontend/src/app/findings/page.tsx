import FindingsExplorer from "@/components/FindingsExplorer";

export default function Findings() {
  return <FindingsExplorer title="Findings" subtitle="Every finding keeps its scanner, location, redacted evidence and full remediation history."
    emptyHint="No findings yet. Run a scan under Assets and scans." />;
}
