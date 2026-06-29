from forensic_suite.engines.alignment import resize_max
from forensic_suite.engines.artifacts import detect
import numpy as np

img = np.zeros((100, 200, 3), dtype="uint8")
small = resize_max(img)

regions, mask = detect(img)

print("Resize-Test:", small.shape)
print("Artefakt-Regionen:", len(regions))
print("Block 3A OK")
