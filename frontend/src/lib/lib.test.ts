import { describe, expect, it } from "vitest";
import { layout } from "./layout";
import { humanSize, pageRange, statusLabel, TRANSITIONS } from "./format";

describe("layout", () => {
  it("ranks assets left to right along dependency edges", () => {
    const pos = Object.fromEntries(layout([{ id: 1 }, { id: 2 }, { id: 3 }], [{ source: 1, target: 2 }, { source: 2, target: 3 }]).map((p) => [p.id, p]));
    expect(pos[1].x).toBe(0); expect(pos[2].x).toBe(300); expect(pos[3].x).toBe(600);
  });
  it("stacks nodes of the same rank vertically", () => {
    const pos = layout([{ id: 1 }, { id: 2 }, { id: 3 }], [{ source: 1, target: 3 }, { source: 2, target: 3 }]);
    expect(pos.find((p) => p.id === 1)!.y).toBe(0); expect(pos.find((p) => p.id === 2)!.y).toBe(120);
  });
  it("does not loop forever on cycles", () => {
    expect(layout([{ id: 1 }, { id: 2 }], [{ source: 1, target: 2 }, { source: 2, target: 1 }])).toHaveLength(2);
  });
  it("handles an empty graph", () => { expect(layout([], [])).toEqual([]); });
});

describe("format", () => {
  it("formats status labels", () => { expect(statusLabel("accepted_risk")).toBe("accepted risk"); expect(statusLabel("in_progress")).toBe("in progress"); });
  it("only offers valid transitions and never skips the reopen step", () => {
    expect(TRANSITIONS.remediated).toEqual(["reopened"]);
    expect(TRANSITIONS.open).not.toContain("reopened");
    for (const [from, tos] of Object.entries(TRANSITIONS)) expect(tos).not.toContain(from);
  });
  it("describes page ranges", () => {
    expect(pageRange(0, 50, 120)).toBe("1-50 of 120"); expect(pageRange(100, 20, 120)).toBe("101-120 of 120"); expect(pageRange(0, 0, 0)).toBe("No results");
  });
  it("prints human sizes", () => { expect(humanSize(512)).toBe("512 B"); expect(humanSize(2048)).toBe("2.0 KB"); expect(humanSize(3 * 1024 * 1024)).toBe("3.0 MB"); });
});
