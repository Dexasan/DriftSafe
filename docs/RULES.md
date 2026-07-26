# Rule philosophy

Migration correctness and migration safety are different. A statement can produce the intended schema while blocking writes, rewriting a large table, or failing because existing rows violate a new constraint.

DriftSafe favors a small set of high-signal checks with actionable remediation. Findings should answer:

1. What database behavior makes this risky?
2. Under which production conditions does it matter?
3. What staged rollout reduces the risk?

Suppression support should require a written justification and expiration. Future rules can use catalog statistics to distinguish a harmless empty table from a multi-terabyte relation.
