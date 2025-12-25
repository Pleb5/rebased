import os
import sys
import subprocess
from pathlib import Path


def main():
    package_dir = Path(__file__).parent.resolve()
    binary_path = package_dir / "based-agent"
    if not binary_path.exists():
        sys.exit(f"Error: based-agent binary not found at {binary_path}")
    os.execv(str(binary_path), [str(binary_path)] + sys.argv[1:])


if __name__ == "__main__":
    main()
