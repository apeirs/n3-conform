"""n3-conform: does a deployed Neo N3 contract really conform to the NEP standards it claims?

Library use (no network needed for compiled artifacts):

    from n3conform import check_artifacts, implemented_standards
    res = check_artifacts(nef_bytes, manifest_dict)   # also takes neo-mamba's NEF / ContractManifest
    if res.failed(strict=False): ...                  # same rule as the CLI's exit code
    implemented_standards(manifest_dict)              # e.g. ["NEP-17", "NEP-29"], to merge into supportedstandards
"""

__version__ = "0.3.1"

from .conform import Result, check_artifacts, check_deployed, check_local  # noqa: E402
from .standards import implemented_standards  # noqa: E402

__all__ = ["Result", "check_artifacts", "check_deployed", "check_local", "implemented_standards", "__version__"]
