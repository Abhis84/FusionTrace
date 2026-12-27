# Testing and validation record

Validated on 2026-12-28 in the project virtual environment (Python 3.14.6):

```sh
cd backend
PYTHONPATH=. .venv/bin/pytest -q --durations=12
.venv/bin/alembic upgrade head
cd ../frontend
npm run build
```

Result: **24 passed**. The suite includes auth/case/evidence access, hash/copy/custody and tampering, async verification jobs, Alembic clean and legacy migration paths, disk/PCAP/browser/mobile adapter fixtures, Volatility JSON parser/dependency honesty, ML preprocessing/model lifecycle, correlation/timeline/graph, copilot/PDF, security controls, and an end-to-end synthetic demo. The demo used actual installed TSK and tshark tools. The memory adapter did not execute Volatility because it is unavailable here. The desktop check is static; no native build ran.

The frontend TypeScript production build completed with `npm run build`. Uvicorn startup completed, but a separate host curl could not reach the process across this environment's isolated command sessions; health behavior is covered in the API tests.

The end-to-end test printed a single-run timing sample for its small synthetic fixture: import and verify 3 evidence items 98.9 ms; disk 221.5 ms; network 689.9 ms; browser 71.4 ms; ML train and score 305.8 ms; correlation/timeline/graph 37.1 ms; PDF generation/download 249.1 ms. These are not throughput benchmarks and do not predict multi-GB or field workloads.

Warnings: FastAPI emits Python 3.14 `asyncio.iscoroutinefunction` deprecation warnings during route registration. No test failed. Windows, live PostgreSQL, native Tauri, and real Volatility analysis remain untested.
