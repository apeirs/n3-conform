"""Compile a contract with neo-mamba, then refuse the build if it does not conform to its NEPs.

    pip install "neo-mamba @ git+https://github.com/CityOfZion/neo-mamba@dbdd4fa32148327371513784270a234733fbc27e" \
                git+https://github.com/apeirs/n3-conform   # Python 3.13 or 3.14

(neo3.compiler is on neo-mamba master, tested at dbdd4fa; the PyPI release 3.3.0 predates it. n3-conform is not on
PyPI: install it from GitHub.)
    python gate.py mamba_token.py [--strict] [--add-standards]

Writes <stem>.nef and <stem>.manifest.json next to the source (neo-mamba's own `neo3 compile` output),
prints the n3-conform report, and exits 1 on a FAIL (or a WARN with --strict). --add-standards merges
the standards the ABI implements but does not declare into the written manifest (neo-mamba#372).
"""

import json
import sys
from pathlib import Path

from neo3.compiler import compile_to_nef

from n3conform import check_artifacts, implemented_standards
from n3conform.cli import render


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    src = Path(args[0]).resolve()
    compile_to_nef(src)
    nef_path, manifest_path = src.with_suffix(".nef"), src.with_suffix(".manifest.json")
    manifest = json.loads(manifest_path.read_text())
    if "--add-standards" in argv:
        declared = manifest.get("supportedstandards") or []
        added = [s for s in implemented_standards(manifest) if s not in declared]
        if added:
            manifest["supportedstandards"] = declared + added
            manifest_path.write_text(json.dumps(manifest, indent=4))
            print(f"added to supportedstandards: {', '.join(added)}")
    res = check_artifacts(nef_path.read_bytes(), manifest)
    sys.stdout.write(render(res, "local"))
    return 1 if res.failed(strict="--strict" in argv) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
