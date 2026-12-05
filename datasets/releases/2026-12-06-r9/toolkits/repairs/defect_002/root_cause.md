# Root cause

Recorded in the fix report: numeric parameters (`--limit`, `--window`, `--burst`, `--n`) were not validated as positive/finite before use in division, so zero/negative/NaN/inf inputs reached arithmetic and crashed instead of producing a usage error.
