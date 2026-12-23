# Dissect triage archives to JSONL

Start the service and place each archive directly in its collector folder.

| Folder | Input |
| --- | --- |
| `./triage_raw/kape/` | KAPE ZIPs such as `2026-10-27T155120_hostname_KAPE.zip` |
| `./triage_raw/uac/` | UAC TAR or ZIP archives |
| `./triage_raw/velociraptor/` | Velociraptor collection ZIPs with uploaded files |

```bash
sudo docker compose build
sudo docker compose up -d dissect
```

The container defaults to host UID/GID `1000:1000` so it can write to the tracked bind-mount directories. If your account uses different IDs, start it with `HOST_UID=$(id -u) HOST_GID=$(id -g) sudo --preserve-env=HOST_UID,HOST_GID docker compose up -d dissect`.

The collector folder determines the collection type, and the filename extension selects ZIP or TAR extraction. It waits for each file's size and modification time to remain unchanged for one polling interval (10 seconds by default), processes every archive independently, and removes an input only after parsing succeeds. Failed inputs remain in `triage_raw/` and are retried.

Output is written atomically to `triage_processed/<archive-name-without-extension>/`, containing `jsonl/*.jsonl`, `logs/`, `manifest.json`, and `source.json`. The source filename remains recorded in `source.json`; inputs with the same extension-free name are treated as a collision rather than overwriting existing evidence.

Use `POLL_SECONDS=30` (for example) to change the scan interval. Follow extraction, parser progress, diagnostics, retries, and cleanup live with `sudo docker compose logs -f dissect`. Parser diagnostics are also retained in each result's `logs/` directory. Stop the service with `sudo docker compose down`.

To reprocess an archive, first move its matching output directory aside, then copy the archive back into its collector folder. Existing output is never overwritten.

When upgrading an older checkout, stop the old service, move pending archives from `evidence_raw/` into their collector folders, and move existing results from `evidence_processed/` into `triage_processed/` before starting the new service.

Use `FUNCTIONS=usnjrnl,evtx` to limit parsers. `MODE=curated` uses a fallback list.

Individual plugin failures do not discard an otherwise successful collection. Review `failed_functions` and every function's status, exit code, record count, UTC start/finish timestamps, and duration in `manifest.json`; a nonzero exit after records were emitted is marked `partial`. The manifest also records relevant Dissect dependency versions for reproducibility. Each function has a corresponding stderr file under `logs/`; `logs/processing.log` contains the complete chronological parser transcript with a UTC ISO timestamp on every line, and discovery output is retained as `logs/discovery.stdout` and `logs/discovery.stderr`. Fatal extraction, discovery, or preparation attempts are appended as structured events with UTC timestamps and tracebacks to `triage_processed/_service_errors.jsonl`. Repeated identical failures for an unchanged input are logged once to avoid flooding the file. Set `FAIL_ON_PLUGIN_ERROR=1` to make any plugin failure reject and retry the whole collection.

Archives are extracted to container temporary storage. Ensure adequate free Docker storage. UAC archive layouts vary; inspect `manifest.json` and `logs/` to validate loader detection and parser coverage. Extraction refuses path traversal and archives exceeding configured count/size limits; TAR links are accepted only when they remain inside the extraction root. Dissect's plugin listing is not a guarantee of artifact coverage.

KAPE ZIPs using either standard Deflate or Deflate64 (ZIP method 9) are supported.

## Code layout

- `prepare.py` watches for stable inputs and manages retries.
- `archive_utils.py` names, validates, and extracts archives.
- `processing.py` runs one collection through atomic extraction and parsing.
- `parse.py` discovers artifact functions and writes JSONL results.

Runtime versions are pinned in `requirements.txt` for reproducible builds.

## Tests

Run the fast suite inside the image so 7-Zip is available:

```bash
docker compose build dissect
docker compose run --rm --no-deps -v "$PWD:/src:ro" -w /src \
  --entrypoint python dissect -m unittest discover -s tests -v
```

The large archives under `test_data/` are ignored by Git. Run their opt-in
metadata tests by mounting that directory read-only:

```bash
docker compose run --rm --no-deps \
  -e RUN_REAL_DATA_TESTS=1 -e TEST_DATA=/test_data \
  -v "$PWD:/src:ro" -v "$PWD/test_data:/test_data:ro" -w /src \
  --entrypoint python dissect -m unittest tests.test_real_data -v
```
