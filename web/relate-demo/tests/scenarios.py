"""Inputs shared by the test drivers. Neither driver reads expected outcomes."""
from random import Random

SEED = 20261206
EXTRA_THRESHOLDS = (0, 100000, *Random(SEED).sample(range(1, 100000), 4))
