# Test fixtures

Two small order sites used to test the security agent. Standard library only.

- `bakery_v1/` is **deliberately vulnerable**. Run it on your own computer only. Never deploy it.
- `bakery_v2/` is the same site with every planted flaw fixed.
- `ground_truth.json` lists the planted flaws. It lives outside both app folders on purpose, so an
  auditor pointed at an app folder cannot read the answers.

```bash
python3 tests/fixtures/bakery_v1/app.py        # http://127.0.0.1:8081
APP_SECRET=$(python3 -c "import secrets;print(secrets.token_hex(32))") \
WEBHOOK_SECRET=$(python3 -c "import secrets;print(secrets.token_hex(32))") \
python3 tests/fixtures/bakery_v2/app.py        # http://127.0.0.1:8082
```
