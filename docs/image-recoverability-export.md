# Controlled Image Recoverability Export

Image Recoverability exports are local, explicit review packages. A normal
analysis, including `--forensic-mode`, does not create them.

## CLI usage

Choose a new destination directory:

```bash
./forensic_suite_cli.py \
  --preset standard \
  --input case-image \
  --export-image-recoverability /chosen/new/export-directory
```

Limit full-image comparisons and optionally include bounded regional crops:

```bash
./forensic_suite_cli.py \
  --preset deep \
  --export-image-recoverability /chosen/new/export-directory \
  --export-top-image-pipelines 2 \
  --export-image-regions
```

`--export-top-image-pipelines` accepts 1 through 8 and defaults to 3. The
destination must not exist. Refusing an existing directory prevents accidental
replacement or mixing of evidence packages.

Quick preset intentionally skips image-recoverability competition, so its
package normally contains a valid empty comparison manifest. Standard, deep,
and expert can export ranked candidates when the analysis produced them.

## Package contents

Every successfully published package contains:

- `manifest.json`: deterministic machine-readable metadata
- `manifest.txt`: short caution and artifact summary
- `index.html`: static local comparison page with inline CSS
- a bounded analysis-image PNG for each page with exported candidates
- at most the requested top-ranked enhanced PNGs per page
- optional region overlay and enhanced regional PNGs

Names use only stable page, rank, pipeline, and region identifiers. Source
names and source paths are never used in artifact names. The manifest contains
transformation steps, review state, ranking score, bounded OCR metrics,
candidate hash, masked preview, region bbox, and safe relative artifact IDs.
It contains no absolute export path and no raw OCR text.

The package is an explicit derived-image export, not a raw-content permission.
Raw OCR text remains excluded even when forensic mode is active.

## Bounds and failure behavior

- maximum image dimension: 1400 pixels
- maximum pages represented in one package: 16
- maximum top pipelines per page: 8
- maximum regions per page: 4
- maximum pipelines per region: 3
- maximum total package files: 64, including manifests and HTML

Files are first written into a temporary sibling directory with atomic
per-file writes. The completed directory is published only after all images,
manifests, and HTML have succeeded. A failure removes the partial directory.
The analysis source is read only and is never used as an export target.

The comparison page has no external scripts, stylesheets, fonts, CDNs, or
network requests. All dynamic HTML values are escaped.

## Interpretation

Enhanced images and OCR metrics are review aids. They do not establish
recovery and require forensic validation. A high score or agreement between
pipelines is not proof that obscured information was recovered.
