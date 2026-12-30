## PR Type (2-Stage Contract-First Workflow)
- [ ] **Stage 1 — Contract / Spec** (interface, schema, failing tests — human-reviewed)
- [ ] **Stage 2 — Implementation** (clean branch behind approved contract — gate-reviewed)
- [ ] **Bugfix / Security Patch** (surgical fix + regression test)

## Summary
- 

## Verification Checklist
- [ ] Started from a clean branch/worktree (no `.env`, `data/`, or personal KB files staged)
- [ ] All Docker Compose ports bound strictly to `127.0.0.1`
- [ ] `PYTHONPATH=src python3 -m unittest discover -s tests -v` passes
- [ ] `mypy --follow-imports=silent` & `static-type-and-fuzz` CI job pass
- [ ] `policy-v1.0.0` integrity unchanged
