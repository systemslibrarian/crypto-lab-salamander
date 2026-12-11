#!/usr/bin/env python3
"""Run one Salamander Challenge program against fresh native games."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from oracle import LAYOUTS, Oracle


def xor(*parts: bytes) -> bytes:
    if not parts or any(len(part) != len(parts[0]) for part in parts):
        raise ValueError("xor inputs must have one common length")
    out = bytearray(len(parts[0]))
    for part in parts:
        for index, value in enumerate(part):
            out[index] ^= value
    return bytes(out)


def run_source(path: Path, kind: str, trials: int) -> dict[str, int | str]:
    source = path.read_text(encoding="utf-8")
    wins = 0
    for _ in range(trials):
        namespace: dict[str, object] = {"__name__": "__student__", "xor": xor}
        exec(compile(source, str(path), "exec"), namespace)
        build = namespace.get("build_input")
        if not callable(build):
            raise TypeError(f"{path}: define def build_input() -> bytes:")
        game = Oracle(kind)
        namespace["oracle"] = game
        answer = build()
        wins += int(game.judge(answer).won)
    return {"kind": kind, "trials": trials, "wins": wins}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--kind", choices=sorted(LAYOUTS), default="gcm-two-keys")
    parser.add_argument("--trials", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.trials <= 500:
        parser.error("--trials must be between 1 and 500")
    print(json.dumps(run_source(args.program, args.kind, args.trials), sort_keys=True))


if __name__ == "__main__":
    main()

