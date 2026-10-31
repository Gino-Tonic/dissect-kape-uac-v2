# Dissect KAPE + UAC to JSONL

Start the service, then place any number of KAPE ZIPs (`2026-10-27T155120_hostname_KAPE.zip`) or UAC TAR archives in `./raw_evidence/`:

```bash
sudo docker compose build
sudo docker compose up -d dissect
```

The container defaults to host UID/GID `1000:1000` so it can write to the tracked bind-mount directories. If your account uses different IDs, start it with `HOST_UID=$(id -u) HOST_GID=$(id -g) sudo --preserve-env=HOST_UID,HOST_GID docker compose up -d dissect`.

The service continuously scans for new archives. It waits for each file's size and modification time to remain unchanged for one polling interval (10 seconds by default), processes every archive independently, and removes an input only after parsing succeeds. Failed inputs remain in `raw_evidence/` and are retried.

Output is written atomically to `processed_jsonl_evidence/<archive-filename>/`, containing `jsonl/*.jsonl`, `logs/`, `manifest.json`, and `source.json`. Using the full archive filename keeps multiple collections from the same host separate.

Use `POLL_SECONDS=30` (for example) to change the scan interval. Follow extraction, parser progress, diagnostics, retries, and cleanup live with `sudo docker compose logs -f dissect`. Parser diagnostics are also retained in each result's `logs/` directory. Stop the service with `sudo docker compose down`.

To reprocess an archive, first move its matching output directory aside, then copy the archive back into `raw_evidence/`. Existing output is never overwritten.

Use `FUNCTIONS=usnjrnl,evtx` to limit parsers. `MODE=curated` uses a fallback list.

Archives are extracted to container temporary storage. Ensure adequate free Docker storage. UAC archive layouts vary; inspect `manifest.json` and `logs/` to validate loader detection and parser coverage. Extraction refuses path traversal and archives exceeding configured count/size limits; TAR links are accepted only when they remain inside the extraction root. Dissect's plugin listing is not a guarantee of artifact coverage.
