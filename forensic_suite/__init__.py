# BEGIN FORENSIC RUNTIME INITIALIZATION
from forensic_suite.core.runtime_tuning import initialize_runtime as _initialize_runtime

RUNTIME_STATUS = _initialize_runtime()
del _initialize_runtime
# END FORENSIC RUNTIME INITIALIZATION

