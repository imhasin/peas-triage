# Development

`src/peas_triage/engine.py` is the single source of truth. After editing it, regenerate the
standalone copies in
[`standalone/`](https://github.com/imhasin/peas-triage/tree/main/standalone) and run the
self-test:

```bash
python3 standalone/_build_standalone.py
python3 -m peas_triage.engine --selftest
```
