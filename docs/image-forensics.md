# Image Forensics Phase 1

Image Forensics Phase 1 adds deterministic, classical image statistics
for forensic review. It does not use AI and does not claim that a
statistic proves manipulation.

Image Recoverability Phase 1 is documented separately in
`docs/image-recoverability.md`. It runs bounded enhancement pipelines
and objective OCR comparison, but enhanced OCR remains a candidate for
review rather than confirmed recovery.

Image Manipulation Detection Phase 2 is documented separately in
`docs/image-manipulation.md`. It adds ELA, JPEG, noise, sharpness,
alpha, and unsupported extension-point indicators as review signals,
not proof of manipulation.

## Signals

Current privacy-safe signals include:

- image dimensions and pixel count
- color mode and channel count
- bit depth
- alpha channel presence
- coarse luminance histogram
- luminance mean, standard deviation, minimum, and maximum
- contrast range and standard deviation
- entropy estimate
- sharpness/focus estimate using Laplacian variance
- edge density estimate
- basic channel statistics and channel imbalance
- saturation mean and standard deviation
- safe compression metadata indicators such as detected JPEG format

Derived review signals may include very low entropy, extreme contrast,
low contrast, high edge density, alpha channel presence, channel
imbalance, or JPEG compression metadata. These are image forensic
signals that require review; they are not proof of manipulation.

## Privacy Rules

The analyzer outputs counts and statistics only. It does not include raw
pixels, image embeddings, private paths, raw OCR text, or source image
content in JSON, API payloads, dashboard views, or default reports.

Forensic mode may add safe numeric references in the evidence graph,
such as entropy or edge density values associated with a signal. It
still does not expose raw pixels or embed source images. The explicit
Image Recoverability export is a separate bounded derived-image workflow;
it does not export general raw image-forensics pixels.

## Current Limits

Phase 1 image forensics remains the general image-statistics layer.
Manipulation-specific ELA, JPEG-grid, local noise, local sharpness,
alpha-boundary, bounded resampling, JPEG recompression, and copy-move
candidate states live in Image Manipulation Detection Phase 2. Candidate
details are safe numeric summaries and bbox pairs only. Neither layer performs camera
model attribution or manipulation verdicts. Risk handling remains
conservative: image statistics can create review signals, but they do
not mark a document unsafe by themselves.

Image-forensics signals may select bounded recoverability pipelines and
regional review areas. This context is distinct from OCR recoverability
evidence and does not prove manipulation.
