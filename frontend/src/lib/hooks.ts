"use client";
import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { useSession } from "./session";

export function useOrgData<T = any>(suffix: string | null) {
  const { orgId } = useSession();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(() => {
    if (!orgId || suffix === null) { setLoading(false); return; }
    setLoading(true);
    api<T>(`/orgs/${orgId}${suffix}`).then((d) => { setData(d); setError(null); }).catch((e) => setError(e.message)).finally(() => setLoading(false));
  }, [orgId, suffix]);
  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
export const SEVERITY_COLOR: Record<string, string> = { critical: "#F0506E", high: "#F5A524", medium: "#8E7CF8", low: "#37D0E6", info: "#5B6781" };
export const EVIDENCE_LABEL: Record<string, string> = { confirmed: "Confirmed finding", potential_exposure: "Potential exposure", unverified_hypothesis: "Unverified hypothesis" };
