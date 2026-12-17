# Contributing

Bug reports, detection rule proposals and pull requests are welcome. For anything larger than a small
fix, open an issue first so the approach can be agreed before you spend time on it.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cd frontend && npm ci && cd ..
```

Run the server against SQLite with the demo lab, as described in the README's quick start, and run the
dashboard with hot reload using `npm run dev` in `frontend/`.

## Checks

CI runs all of these, and a pull request should pass them locally first:

```bash
ruff check src tests scripts
ruff format --check src tests scripts
mypy
pytest
cd frontend && npm run build
```

To run the suite against PostgreSQL, point `SENTINEL_TEST_DATABASE_URL` at an empty database, for
example `postgresql+psycopg://sentinel:pw@localhost:5432/sentinel_test`.

## Guidelines

- **Detection rules** need a positive and a negative test, a written false-positive profile, and an
  ATT&CK mapping only where the behaviour really is that technique. Regenerate the rule reference with
  `python scripts/gen_rule_docs.py`. See [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md).
- **Schema changes** need an Alembic migration:
  `alembic revision --autogenerate -m "short description"`, then review the generated file.
  `tests/test_migrations.py` fails if models and migrations disagree.
- **The agent stays read-only.** Changes that make the agent modify the host, or accept commands from
  the server, will not be merged.
- **Monitoring stays local.** No scanning or probing of other machines.
- **No real data.** Tests, fixtures and examples use synthetic hostnames, `example.com` domains and
  the RFC 5737 address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- **New API routes** declare a permission from `rbac.py` and get a test that a lower role receives 403.
  State-changing actions write an audit entry.

## Commits

Write commit messages in the imperative ("Add …", "Fix …") with a body that explains why, when it is
not obvious. Keep unrelated changes in separate commits.
