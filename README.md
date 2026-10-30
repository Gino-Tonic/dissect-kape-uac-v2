# Dissect KAPE + UAC to JSONL

Place one KAPE ZIP (`2026-10-27T155120_hostname_KAPE.zip`) or UAC TAR archive in `./evidence/`, then run:

```bash
mkdir -p evidence output
sudo docker compose build
sudo docker compose run --rm dissect
```

Output: `output/<hostname>/jsonl/*.jsonl`, `logs/`, `manifest.json`, `source.json`.

If multiple archives exist, select one: `SOURCE=filename.tar.gz sudo -E docker compose run --rm dissect`.

For unpacked `./evidence/C/` KAPE or unpacked UAC, specify `HOSTNAME_OVERRIDE=hostname`.

To rerun a host: `OVERWRITE=1 sudo -E docker compose run --rm dissect` (existing files are overwritten individually; remove stale outputs manually before rerun).

Use `FUNCTIONS=usnjrnl,evtx` to limit parsers. `MODE=curated` uses a fallback list.

Archives are extracted to container temporary storage. Ensure adequate free Docker storage. UAC archive layouts vary; inspect `manifest.json` and `logs/` to validate loader detection and parser coverage. Extraction refuses path traversal, links, and archives exceeding configured count/size limits. Dissect's plugin listing is not a guarantee of artifact coverage.
