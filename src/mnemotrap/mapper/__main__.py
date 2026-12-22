"""Map a recorded Wazuh archive.

    python -m mnemotrap.mapper ARCHIVE --inventory lab/inventory.yaml

Actions go to standard output as JSON lines, coverage to standard error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import map_archive
from mnemotrap.mapper.mapper import Mapper


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.mapper", description="Map a Wazuh archive.")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    mapper = Mapper(Inventory.load(options.inventory))
    for action in map_archive(mapper, options.archive):
        print(action.model_dump_json())

    coverage = mapper.coverage
    print(f"mapped share of relevant decisions: {coverage.rate:.1%}", file=sys.stderr)
    print(f"audit events behind processes: {coverage.absorbed}", file=sys.stderr)
    for name in ("mapped", "ignored", "unmapped"):
        counts = getattr(coverage, name)
        print(f"{name}: {counts.total()}", file=sys.stderr)
        for key, count in counts.most_common():
            print(f"  {count:6} {key}", file=sys.stderr)


if __name__ == "__main__":
    main()
