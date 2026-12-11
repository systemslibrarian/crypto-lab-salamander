# Salamander Python kit

This kit mirrors the browser Challenge with independently implemented Python
oracles and checkers. It requires Python 3.11 or newer and `cryptography`; AES
is never reimplemented here.

```sh
python3 -m pip install -r requirements.txt
python3 run_game.py solutions/gcm_two_keys.py --kind gcm-two-keys --trials 10
python3 run_game.py solutions/gcm_two_keys.py --kind cau-c1-two-keys --trials 10
python3 run_game.py solutions/ad_collision.py --kind cau-c1-ad --trials 10
python3 run_game.py solutions/ad_collision.py --kind cau-c4-ad --trials 10
```

Every program defines `def build_input() -> bytes:`. The exact serialization is
shown in its starter. A new oracle, keys, nonce, associated data and message (as
applicable) are sampled for every trial. `oracle.challenge(None)` returns only
public parameters. `oracle.aes(pairs)` accepts packed 16-byte-key/16-byte-block
pairs, at most 128 per call and 16,384 total per game.

The browser and native implementations independently reproduce
`fixtures/vectors.json`, including multi-block CAU-C1 and CAU-C4 inputs. The
browser uses WebCrypto for ordinary AES-GCM; this kit uses `cryptography`.

