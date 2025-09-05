# Static-only Triage Suggester

- Environment-aware + Scoring + optional YARA
- Usage:
  ```bash
  python static_triage_suggester.py <sample> [--env windows|linux|mac] [--json] [--rules rules.yaml] [--yara rules.yar]
