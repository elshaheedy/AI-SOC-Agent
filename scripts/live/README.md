# Live scripts

These scripts talk to real services (Elastic, IRIS, ClickUp, the local TIP) using
the `config.json` in the repository root. They used to sit under `tests/`, where
pytest collected them and they failed or hung without network access.

Run them by hand, for example:

```bash
python scripts/live/get_recent_alerts.py --help
python scripts/live/clear_all.py --help
```

Some of them delete data (`clear_all.py`, `clear_last_24_hours.py`). Point them only
at a lab environment.
