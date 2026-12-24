# Salamander Challenge: the Python kit

The same five games as the Challenge on the Salamander page, on your own computer.
You need Python 3.11 or newer and the `cryptography` package.

## Start here

```sh
python3 -m pip install -r requirements.txt
python3 run_game.py starters/gcm_two_keys.py                 # the starter: it runs and loses
python3 -m unittest discover -s tests                        # the kit's own tests
```

Run these commands in this folder. Write your program in a new file, for example
`my_attack.py`, and run `python3 run_game.py my_attack.py --kind gcm-two-keys`.
Add `--trials 20` to choose the number of fresh games (1 to 500; the default is 10).

## The games

Your program defines `def build_input() -> bytes:` and returns one byte string. In
the formats below, `||` means joined. `c` is 16 ciphertext bytes, then the tag.

| `--kind` | Your task | What to return |
|---|---|---|
| `gcm-two-keys` | One AES-GCM ciphertext that both published keys accept | `c \|\| m1 \|\| m2`: 32 + 16 + 16 bytes |
| `cau-c1-two-keys` | The same task against CAU-C1 | the same format |
| `cau-c1-t24` | One CAU-C1 ciphertext with a 24-bit tag for two keys that you choose | `key1 \|\| key2 \|\| aad1 \|\| aad2 \|\| c \|\| m1 \|\| m2`: 16 + 16 + 16 + 16 + 19 + 16 + 16 bytes |
| `cau-c1-ad` | Two associated-data strings with the same CAU-C1 ciphertext | `aad1 \|\| aad2`: 32 + 32 bytes |
| `cau-c4-ad` | The same task against CAU-C4 | the same format |

`m1` and `m2` are the messages that `c` decrypts to under key 1 and key 2.

Your program can use a global `oracle` with two methods:

- `oracle.challenge(None)` returns the public values of this game as a dict. Every
  input is public; nothing is hidden from your program.
- `oracle.aes(pairs)` returns AES-128 of each pair. Join the pairs into one byte
  string: 16 key bytes, then 16 block bytes, for each pair. One call takes at most
  128 pairs, and one game allows 16,384 AES blocks and 1,024 oracle calls.

The page's helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`
are in scope here too.

## How a game is won

In the first three games the checker decrypts your ciphertext under both keys. You
win if both tags verify and each key gives the message that you stated. In the last
two it encrypts the published message with both associated-data strings. You win if
the two ciphertexts are the same. Every game has new random values, so an old answer
does not win again.

These end the game and the whole batch as an error, never as a win or a loss, even
when your program catches the error:

- a wrong oracle call, or a call over a limit;
- an answer of the wrong type or length (bytes are asked for; as on the page, a dict
  with the named fields as bytes is accepted too);
- a program that raises an error, or a game that takes longer than 4 seconds.

The page and this kit use the same words for results and refusals. They are in
`fixtures/messages.json`, which the page reads too.

Before each run, predict the share of games that your program will win.

## What is in the kit

- `starters/`: the page's starter for each game. They return an answer in the right
  format that does not win.
- `solutions/`: the page's worked programs. Try the Challenge yourself before you open
  them. `gcm_two_keys.py` plays the first two games, `truncated_birthday.py` the third,
  and `ad_collision.py` the last two.
- `run_game.py`: plays fresh games and counts the wins. As on the page, your program
  runs in a separate Python process. It gets the `oracle` and nothing else; the game
  and the checker stay in the `run_game.py` process.
- `oracle.py`: the games and the checker. AES and AES-GCM come from `cryptography`;
  CAU-C1 and CAU-C4 are written there from their definitions.
- `labkit/helpers.py`: the page's helpers.
- `fixtures/vectors.json`: test vectors with multi-block inputs. The page's code and
  the kit's code both reproduce them.
- `fixtures/decisions.json`: 76 answers and calls that the page and the kit must decide
  alike. Both test suites play them.
- `tests/test_kit.py`: the kit's tests.
