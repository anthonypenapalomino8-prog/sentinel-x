export const statusLabel = (s: string) => s.replace(/_/g, " ");

export const TRANSITIONS: Record<string, string[]> = {
  open: ["acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"],
  reopened: ["acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"],
  acknowledged: ["in_progress", "remediated", "accepted_risk", "false_positive"],
  in_progress: ["acknowledged", "remediated", "accepted_risk", "false_positive"],
  remediated: ["reopened"], accepted_risk: ["reopened"], false_positive: ["reopened"],
};

export function pageRange(offset: number, shown: number, total: number): string {
  if (total === 0 || shown === 0) return "No results";
  return `${offset + 1}-${offset + shown} of ${total}`;
}

export function humanSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}
