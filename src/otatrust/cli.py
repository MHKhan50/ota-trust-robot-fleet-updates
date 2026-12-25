import argparse
import pathlib

from .study import run


def main() -> None:
    p = argparse.ArgumentParser(description="Run the OTA-Trust attack matrix and staged-rollout study.")
    p.add_argument("--out", default="results")
    a = p.parse_args()
    s = run(pathlib.Path(a.out))
    for d, v in s["attacks_blocked"].items():
        print(f"{d:18} blocks {v}/{s['attacks']} attacks, allows {s['legitimate_working'][d]}/2 legitimate updates")


if __name__ == "__main__":
    main()
