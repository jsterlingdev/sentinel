## Summary

<!-- What does this change and why? -->

## Checklist

- [ ] `ruff check`, `ruff format --check`, `mypy` and `pytest` pass locally
- [ ] Dashboard changes: `npm run build` passes in `frontend/`
- [ ] New behaviour has tests (detection rules: positive **and** negative cases)
- [ ] Schema changes include an Alembic migration (`tests/test_migrations.py` passes)
- [ ] No secrets, real hostnames, IPs, usernames or production logs in code, tests or fixtures
- [ ] Docs updated (README, `docs/DETECTION_RULES.md`, `docs/THREAT_MODEL.md` as relevant)
