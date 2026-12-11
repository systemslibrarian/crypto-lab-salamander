from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PYTHON_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PYTHON_DIR))

from oracle import Oracle, _aes_block, cau_c1_decrypt, cau_c1_encrypt, cau_c4_decrypt, cau_c4_encrypt, parse_serialized
from run_game import run_source


class SalamanderKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads((PYTHON_DIR / "fixtures" / "vectors.json").read_text(encoding="utf-8"))

    def test_independent_vectors_include_multiblock_inputs(self) -> None:
        vector = self.vectors
        key = bytes.fromhex(vector["key"])
        nonce = bytes.fromhex(vector["nonce"])
        aad = bytes.fromhex(vector["aad"])
        message = bytes.fromhex(vector["message"])
        self.assertGreater(len(aad), 16)
        self.assertGreater(len(message), 32)
        self.assertEqual(_aes_block(key, bytes.fromhex(vector["aes_block_input"])).hex(), vector["aes_block_output"])
        self.assertEqual(cau_c1_encrypt(key, nonce, aad, message).hex(), vector["cau_c1"])
        self.assertEqual(cau_c1_encrypt(key, nonce, aad, message, 3).hex(), vector["cau_c1_t24"])
        self.assertEqual(cau_c4_encrypt(key, nonce, aad, message).hex(), vector["cau_c4"])
        self.assertEqual(cau_c1_decrypt(key, nonce, aad, bytes.fromhex(vector["cau_c1"])), message)
        self.assertEqual(cau_c4_decrypt(key, nonce, aad, bytes.fromhex(vector["cau_c4"])), message)

    def test_fixed_serializations_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "exactly 64 bytes"):
            parse_serialized("gcm-two-keys", bytes(63))
        with self.assertRaisesRegex(ValueError, "exactly 115 bytes"):
            parse_serialized("cau-c1-t24", bytes(114))
        self.assertEqual(set(parse_serialized("cau-c1-ad", bytes(64))), {"aad1", "aad2"})

    def test_gcm_solution_wins_and_same_program_loses_against_cau_c1(self) -> None:
        solution = PYTHON_DIR / "solutions" / "gcm_two_keys.py"
        self.assertEqual(run_source(solution, "gcm-two-keys", 3)["wins"], 3)
        self.assertEqual(run_source(solution, "cau-c1-two-keys", 3)["wins"], 0)

    def test_ad_collision_wins_and_same_program_loses_against_cau_c4(self) -> None:
        solution = PYTHON_DIR / "solutions" / "ad_collision.py"
        self.assertEqual(run_source(solution, "cau-c1-ad", 3)["wins"], 3)
        self.assertEqual(run_source(solution, "cau-c4-ad", 3)["wins"], 0)

    def test_oracle_errors_are_sticky(self) -> None:
        game = Oracle("gcm-two-keys")
        with self.assertRaisesRegex(ValueError, "packed pairs"):
            game.aes(bytes(31))
        with self.assertRaisesRegex(ValueError, "packed pairs"):
            game.challenge(None)


if __name__ == "__main__":
    unittest.main()

