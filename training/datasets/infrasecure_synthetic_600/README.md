# InfraSecure Synthetic Dataset Package

- Provenance: SYNTHETIC only; no real lab telemetry.
- Total trainer rows: 600 (480 train / 60 validation / 60 test).
- Original source rows: 200 (150 attack / 50 benign).
- Augmentation: 3 deterministic prompt templates per source record.
- Split seed: 20261210.
- Ratios: 80% / 10% / 10%.
- Split strategy: stratified grouped split by detected/category; all variants from one source record stay in one split.
- Training: not performed.

IMPORTANT: The 600 rows are three template renderings of 200 synthetic source examples, not 600 independent observations. Earlier reported metrics were described as synthetic-data experiments, but this package is not claimed to reproduce their exact artifacts.

The checked-in `source/` and `splits/` files are recorded individually in
`training/dataset_manifest.json`. Their hashes and row counts were checked
against the package provenance manifest. The source-record creator and its
Git commit were not available; the supplied package commit identifies the
generated split package, not the unavailable original source-generation
history.

To regenerate the splits without overwriting existing files, run from the
repository root and choose a new output directory each time:

```powershell
python training/regenerate_synthetic_dataset.py `
  --source training/datasets/infrasecure_synthetic_600/source/cybersecurity_event_dataset_200.jsonl `
  --output-dir training/datasets/infrasecure_synthetic_600/regenerated_20261210 `
  --seed 20261210
```

The wrapper refuses an existing output directory and adds the new files'
hashes and provenance to the root manifest. This 600-row package is not the
exact dataset used for the earlier metrics; those earlier results remain
synthetic and are not reproduced by this package. See
`PROVENANCE_MANIFEST.json` for the supplied package's provenance details.
