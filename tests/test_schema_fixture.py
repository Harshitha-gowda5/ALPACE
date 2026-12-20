from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from schema import _self_test  # noqa: E402


def main() -> int:
    return _self_test()


if __name__ == "__main__":
    raise SystemExit(main())
