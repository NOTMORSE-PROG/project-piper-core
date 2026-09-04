# Datasets

`fixtures/` is committed and deterministic. It exists to prove round trips,
report generation, and category traversal. Its files are too small and too
predictable for performance or generalization claims.

- `local/`: ignored private/proprietary inputs.
- `downloads/`: ignored downloaded corpora before curation.

Every real corpus needs an experiment record containing origin, license,
retrieval/generation command, archive and file SHA-256 values, frozen role, and
exclusions. Do not commit data unless redistribution is permitted.
