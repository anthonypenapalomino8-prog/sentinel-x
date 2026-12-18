# Risk scoring methodology (v1.1)

The SENTINEL X score (0-100) is a **prioritization aid, not a CVSS score**, and is always labelled as such.

1. **Base**: CVSS base x10 if a source reported it; otherwise scanner severity (critical 90, high 70, medium 45, low 20, info 5).
2. **EPSS**: + 15 x probability, only if known.
3. **CISA KEV**: + 15 if listed. `unknown` (no intel) is distinct from `not listed`; unknown adds nothing and is stated.
4. **Asset criticality** multiplier: low 0.8, medium 0.9, high 1.0, critical 1.1, using the *effective* criticality:
   the highest criticality among assets reachable via outgoing relationships (risk propagation, cycle-safe).
5. **Internet exposure**: x1.1.
6. **Confidence**: high 1.0, medium 0.85, low 0.6.
7. Clamp to 0-100. Categories: critical >= 85, high >= 65, medium >= 40, else low.

**Evidence class** (kept separate from the score): `confirmed` (code/config finding), `potential_exposure`
(vulnerable package present, reachability unverified), `unverified_hypothesis` (low confidence).
Every result carries a human-readable `reasons` list. Weights are heuristics and have not been empirically calibrated.

## Calibration history
v1.0 used multipliers up to 1.3 x 1.15, so a *high*-severity Bandit finding (MD5 usage) on an exposed critical-service asset scored 100 and
was labelled critical, and many findings saturated at 100. Found by running the demo data; v1.1 compresses the multipliers so
a "critical" category now requires strong signals (e.g. KEV listing, high EPSS or a high CVSS) on top of asset context.
A regression test asserts that a plain high-severity finding on the most critical, exposed asset is not categorised critical.
