"""Tests of the take-home kit: the same games, rules, refusals and results as the page.

Run them from the python folder with:  python3 -m unittest discover -s tests
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PYTHON_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PYTHON_DIR))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import Game, GameError, _aes_block, cau_c1_decrypt, cau_c1_encrypt, cau_c4_decrypt, cau_c4_encrypt, gcm_encrypt  # noqa: E402

WORDS = json.loads((PYTHON_DIR / "fixtures" / "messages.json").read_text(encoding="utf-8"))
DECISIONS = json.loads((PYTHON_DIR / "fixtures" / "decisions.json").read_text(encoding="utf-8"))
VECTORS = json.loads((PYTHON_DIR / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
ERRORS = WORDS["errors"]


def read(path: str) -> str:
    return (PYTHON_DIR / path).read_text(encoding="utf-8")


def program(body: str) -> str:
    return "def build_input() -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source: str, kind: str, trials: int = 1, time_limit: float = run_game.TIME_LIMIT) -> list:
    with run_game.Runner(source, time_limit) as runner:
        return [runner.play(Game(kind)) for _ in range(trials)]


def wins(source: str, kind: str, trials: int) -> int:
    return sum(outcome.won for outcome in play(source, kind, trials))


def stopped(source: str, kind: str = "gcm-two-keys", time_limit: float = run_game.TIME_LIMIT) -> str:
    try:
        play(source, kind, 1, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def revive(value: object) -> object:
    """{"__bytes__": hex} and {"__zeros__": count} become bytes."""
    if isinstance(value, list):
        return [revive(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {"__bytes__"}:
            return bytes.fromhex(value["__bytes__"])
        if set(value) == {"__zeros__"}:
            return bytes(value["__zeros__"])
        return {key: revive(item) for key, item in value.items()}
    return value


class Constructions(unittest.TestCase):
    def test_independent_vectors_include_multiblock_inputs(self) -> None:
        key, nonce, aad, message = (bytes.fromhex(VECTORS[name]) for name in ("key", "nonce", "aad", "message"))
        self.assertGreater(len(aad), 16)
        self.assertGreater(len(message), 32)
        self.assertEqual(_aes_block(key, bytes.fromhex(VECTORS["aes_block_input"])).hex(), VECTORS["aes_block_output"])
        self.assertEqual(gcm_encrypt(key, nonce, aad, message).hex(), VECTORS["gcm"])
        self.assertEqual(cau_c1_encrypt(key, nonce, aad, message).hex(), VECTORS["cau_c1"])
        self.assertEqual(cau_c1_encrypt(key, nonce, aad, message, 3).hex(), VECTORS["cau_c1_t24"])
        self.assertEqual(cau_c4_encrypt(key, nonce, aad, message).hex(), VECTORS["cau_c4"])
        self.assertEqual(cau_c1_decrypt(key, nonce, aad, bytes.fromhex(VECTORS["cau_c1"])), message)
        self.assertEqual(cau_c4_decrypt(key, nonce, aad, bytes.fromhex(VECTORS["cau_c4"])), message)


class Decisions(unittest.TestCase):
    def test_every_case_is_decided_as_on_the_page(self) -> None:
        self.assertEqual(len(DECISIONS["cases"]), 76)
        for case in DECISIONS["cases"]:
            with self.subTest(case["name"]):
                parameters = {name: bytes.fromhex(value) for name, value in DECISIONS["parameters"][case["kind"]].items()}
                game = Game(case["kind"], parameters)
                failures = []
                for call in case.get("calls", []):
                    for _ in range(call.get("times", 1)):
                        try:
                            getattr(game, call["method"])(revive(call["argument"]))
                        except GameError as error:
                            failures.append(str(error))
                if "error" in case:
                    with self.assertRaises(GameError) as caught:
                        game.finish(revive(case["answer"]))
                    self.assertEqual(str(caught.exception), case["error"])
                    self.assertEqual(set(failures), {case["error"]} if case.get("calls") else set())
                else:
                    outcome = game.finish(revive(case["answer"]))
                    self.assertEqual(failures, [])
                    self.assertEqual((outcome.won, outcome.title, outcome.detail),
                                     (case["won"], WORDS["titles"]["won" if case["won"] else "lost"], case["detail"]))

    def test_fixed_serializations_fail_closed(self) -> None:
        with self.assertRaisesRegex(GameError, "exactly 64 serialized bytes"):
            oracle.parse_answer("gcm-two-keys", bytes(63))
        with self.assertRaisesRegex(GameError, "exactly 115 serialized bytes"):
            oracle.parse_answer("cau-c1-t24", bytes(114))
        self.assertEqual(set(oracle.parse_answer("cau-c1-ad", bytes(64))), {"aad1", "aad2"})

    def test_budget_allows_exactly_16384_blocks(self) -> None:
        self.assertEqual((oracle.AES_BUDGET, oracle.AES_PAIRS_PER_CALL), (16_384, 128))
        game = Game("cau-c1-t24")
        for _ in range(127):
            game.aes(bytes(32 * 128))
        game.aes(bytes(32 * 127))
        self.assertEqual(len(game.aes(bytes(32))), 16)
        with self.assertRaisesRegex(GameError, "16384 AES blocks"):
            game.aes(bytes(32))

    def test_a_finished_game_is_closed(self) -> None:
        game = Game("gcm-two-keys")
        self.assertFalse(game.finish(bytes(64)).won)
        for again in (lambda: game.finish(bytes(64)), lambda: game.challenge(None), lambda: game.aes(bytes(32))):
            with self.assertRaisesRegex(GameError, "already closed"):
                again()

    def test_public_values_are_fresh_and_come_from_the_system(self) -> None:
        sizes = {"gcm-two-keys": [12, 16, 16, 16], "cau-c1-two-keys": [12, 16, 16, 16], "cau-c1-t24": [12],
                 "cau-c1-ad": [12, 16, 16], "cau-c4-ad": [12, 16, 16]}
        self.assertEqual(set(sizes), set(oracle.LAYOUTS))
        for kind, expected in sizes.items():
            with mock.patch("oracle.os.urandom", wraps=oracle.os.urandom) as source:
                views = [Game(kind).challenge(None) for _ in range(20)]
            self.assertEqual([call.args[0] for call in source.call_args_list], expected * 20)
            values = [value for view in views for value in view.values() if isinstance(value, bytes)]
            self.assertEqual(len(values), 20 * len(expected))
            self.assertEqual(len(set(values)), len(values))


class Programs(unittest.TestCase):
    def test_gcm_solution_wins_and_same_program_loses_against_cau_c1(self) -> None:
        solution = read("solutions/gcm_two_keys.py")
        self.assertEqual(wins(solution, "gcm-two-keys", 10), 10)
        self.assertEqual(wins(solution, "cau-c1-two-keys", 10), 0)

    def test_ad_collision_wins_and_same_program_loses_against_cau_c4(self) -> None:
        solution = read("solutions/ad_collision.py")
        self.assertEqual(wins(solution, "cau-c1-ad", 10), 10)
        self.assertEqual(wins(solution, "cau-c4-ad", 10), 0)

    def test_birthday_solution_reaches_its_prediction(self) -> None:
        # Predicted 0.865: 60 games with 40 or fewer wins has probability 7.5e-5.
        self.assertGreaterEqual(wins(read("solutions/truncated_birthday.py"), "cau-c1-t24", 60), 41)

    def test_starters_run_and_lose(self) -> None:
        for kind in oracle.LAYOUTS:
            self.assertEqual(wins(read(f"starters/{kind.replace('-', '_')}.py"), kind, 3), 0)

    def test_an_answer_does_not_win_twice(self) -> None:
        game = Game("gcm-two-keys")
        scope = {name: getattr(__import__("labkit.helpers", fromlist=["x"]), name) for name in ("xor",)}
        scope["oracle"] = game
        exec(read("solutions/gcm_two_keys.py"), scope)
        answer = scope["build_input"]()
        self.assertTrue(game.finish(answer).won)
        self.assertFalse(Game("gcm-two-keys").finish(answer).won)


class SeparateProcess(unittest.TestCase):
    """The program must not reach the game or the checker."""

    def test_the_oracle_offers_two_methods_and_nothing_else(self) -> None:
        for body in ("oracle.judge = lambda a: True", "oracle.kind = 'gcm-two-keys'", "oracle.aes = None"):
            self.assertIn("read-only", stopped(program(body + "\nreturn bytes(64)"), "cau-c1-two-keys"))
        for body in ("oracle._parameters", "oracle.finish(b'')", "oracle.kind"):
            self.assertIn("has no method", stopped(program(body + "\nreturn bytes(64)"), "cau-c1-two-keys"))

    def test_changing_the_kit_from_inside_the_program_does_not_win(self) -> None:
        patches = program(
            "import gc, os, sys\n"
            "import oracle as kit\n"
            "kit.judge = lambda *a: (True, True, True, 'x')\n"
            "kit.cau_c1_encrypt = kit.cau_c4_encrypt = lambda *a: b''\n"
            "kit.cau_c1_decrypt = lambda *a: bytes(16)\n"
            "kit.hmac.new = lambda *a: type('H', (), {'digest': lambda s: bytes(32)})()\n"
            "os.urandom = lambda n: bytes(n)\n"
            "games = [o for o in gc.get_objects() if type(o).__name__ in ('Game', 'Runner')]\n"
            "frame = sys._getframe()\n"
            "while frame:\n"
            "    games += [v for v in frame.f_locals.values() if type(v).__name__ == 'Game']\n"
            "    frame = frame.f_back\n"
            "if games: raise RuntimeError('found the game')\n"
            "return bytes(32) + bytes([1]) * 32"
        )
        for kind in ("cau-c1-two-keys", "cau-c1-ad", "cau-c4-ad"):
            self.assertEqual(wins(patches, kind, 5), 0)

    def test_equality_tricks_do_not_win(self) -> None:
        source = (
            "class Any(bytes):\n    def __eq__(self, other): return True\n    def __ne__(self, other): return False\n"
            "    def __hash__(self): return 0\n    def __getitem__(self, i): return Any(16)\n"
            + program("return Any(bytes(64))")
        )
        for kind in ("cau-c1-two-keys", "cau-c4-ad"):
            self.assertEqual(wins(source, kind, 3), 0)


class Runner(unittest.TestCase):
    def test_first_broken_rule_ends_the_game_even_when_caught(self) -> None:
        caught = "try:\n    {}\nexcept Exception:\n    pass\nreturn bytes(64)"
        self.assertEqual(stopped(program(caught.format("oracle.aes(bytes(31))"))), ERRORS["aes_input"])
        self.assertEqual(stopped(program(caught.format("oracle.challenge(1)"))), ERRORS["challenge_argument"])
        # An error raised in the program's own process, before the call is sent, counts too.
        self.assertIn("too large to send", stopped(program(caught.format("oracle.aes(2**60)"))))

    def test_refusals_and_conversions(self) -> None:
        self.assertEqual(stopped(program("oracle.challenge()\nreturn bytes(64)")), ERRORS["challenge_argument"])
        self.assertEqual(stopped(program("oracle.aes(bytes(16), bytes(16))\nreturn bytes(64)")), ERRORS["aes_input"])
        self.assertEqual(stopped(program("oracle.aes(bytes(20000))\nreturn bytes(64)")), "Wire byte array exceeds the length limit.")
        self.assertIn("exactly 64 serialized bytes", stopped(program("return bytes(63)")))
        self.assertIn("Python build_input() returns", stopped(program("return 5")))
        self.assertIn("without returning anything", stopped(program("oracle.challenge(None)")))
        self.assertIn("Line 2: ValueError: my mistake", stopped(program("raise ValueError('my mistake')")))
        self.assertIn("entry point", stopped("x = 1\n"))
        self.assertIn("ended its Python process", stopped(program("import os\nos._exit(0)")))
        for body in ("oracle.aes(bytearray(32))\nreturn bytearray(64)", "oracle.aes(memoryview(bytes(32)))\nreturn memoryview(bytes(64))"):
            self.assertFalse(play(program(body), "gcm-two-keys")[0].won)

    def test_oracle_call_limit(self) -> None:
        body = "for _ in range({}):\n    oracle.aes(bytes(32))\nreturn bytes(64)"
        self.assertFalse(play(program(body.format(1024)), "gcm-two-keys")[0].won)
        self.assertIn("at most 1,024 oracle calls", stopped(program(body.format(1025))))

    def test_the_oracle_may_also_be_an_argument_or_awaited(self) -> None:
        argument = "def build_input(oracle) -> bytes:\n    return bytes(48 + len(oracle.aes(bytes(32))))\n"
        self.assertFalse(play(argument, "gcm-two-keys")[0].won)
        waiting = "async def build_input() -> bytes:\n    return bytes(48 + len(await oracle.aes(bytes(32))))\n"
        self.assertFalse(play(waiting, "gcm-two-keys")[0].won)
        lazy = "async def build_input() -> bytes:\n    oracle.aes(bytes(32))\n    return bytes(64)\n"
        self.assertIn("Await every oracle call", stopped(lazy))

    def test_each_game_starts_with_fresh_variables(self) -> None:
        source = "seen = []\n" + program("seen.append(1)\nassert len(seen) == 1\nreturn bytes(64)")
        self.assertEqual(len(play(source, "gcm-two-keys", 3)), 3)

    def test_time_limit(self) -> None:
        self.assertEqual(run_game.TIME_LIMIT, WORDS["limits"]["python_seconds_per_game"])
        self.assertIn("took longer than 0.5 seconds", stopped(program("import time\ntime.sleep(3)\nreturn bytes(64)"), time_limit=0.5))

    def test_run_game_as_a_command(self) -> None:
        def run(*arguments: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(PYTHON_DIR / "run_game.py"), *arguments], cwd=PYTHON_DIR, capture_output=True, text=True, encoding="utf-8", timeout=120)

        done = run("solutions/gcm_two_keys.py", "--trials", "10")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(WORDS["exercises"]["gcm-two-keys"]["label"], done.stdout)
        self.assertIn("10/10 wins", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            wrong = Path(folder) / "wrong.py"
            wrong.write_text(program("oracle.aes(b'')\nreturn bytes(64)"), encoding="utf-8")
            failed = run(str(wrong), "--trials", "5")
        self.assertEqual(failed.returncode, 1)
        self.assertIn(ERRORS["aes_input"], failed.stdout)
        self.assertIn("0 games were completed", failed.stdout)
        self.assertEqual(run("solutions/gcm_two_keys.py", "--trials", "501").returncode, 2)


if __name__ == "__main__":
    unittest.main()
