"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,          # characters
    'need_lower': True,        # a to z
    'need_upper': True,        # A to Z
    'need_digit': True,        # 0 to 9
    'need_symbol': True,       # anything else, such as ! # @ or a space
    'passphrase_length': 20,   # a password this long does not need the four kinds above
}

# Guesses a second: offline is about one graphics card against a fast hash such as MD5; online is a login
# form that locks the account for 15 minutes after 5 wrong tries (20 tries an hour).
RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    """One part of a password and how many guesses that part costs an attacker."""
    start: int                 # index of its first character
    end: int                   # index just after its last character, as in password[start:end]
    kind: str                  # word, sequence, repeat, keyboard, year, breached or brute force
    guesses: float
    detail: str = ''           # for example 'swapped' when a word had look-alike symbols in it


@dataclass
class Report:
    """What analyse() found. It never keeps the password itself."""
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------ practice files (done)
def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def load_ranked(path: Path) -> dict[str, int]:
    """{entry: rank}: the first line is rank 1, the most likely guess."""
    ranked: dict[str, int] = {}
    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)
    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    """The kind of one character and how many characters that kind has."""
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100        # letters and signs beyond plain ASCII, such as é or ₹


# ------------------------------------------------------------------------------ TODO 1: the policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    problems = []

    if len(password) < policy['min_length']:
        problems.append(f"Use at least {policy['min_length']} characters.")

    if len(password) < policy['passphrase_length']:
        if policy['need_lower'] and not any('a' <= c <= 'z' for c in password):
            problems.append("Add a lowercase letter.")

        if policy['need_upper'] and not any('A' <= c <= 'Z' for c in password):
            problems.append("Add an uppercase letter.")

        if policy['need_digit'] and not any('0' <= c <= '9' for c in password):
            problems.append("Add a digit.")

        if policy['need_symbol'] and not any(char_kind(c)[0] in ('symbol', 'other') for c in password):
            problems.append("Add a symbol.")

    if username and username.casefold() in password.casefold():
        problems.append("Do not include your username.")

    return problems

# ------------------------------------------------------------------------------ TODO 2: the naive estimate
def charset_bits(password: str) -> float:
    if not password:
        return 0.0

    pool = 0
    kinds = set()

    for ch in password:
        kind, size = char_kind(ch)

        if kind not in kinds:
            kinds.add(kind)
            pool += size

    return len(password) * math.log2(pool)

# ------------------------------------------------------------------------------ patterns (done)
LEET = {'4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
        '7': 't', '+': 't', '2': 'z'}
KEY_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./']


def _plain_forms(piece: str) -> list[str]:
    """piece in lowercase with look-alike symbols turned back into letters ('1' can be i or l)."""
    forms = ['']
    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]
    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)
    if upper == 0:
        return 1
    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2
    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    """Common words anywhere in the password, in any case, with look-alike symbols such as @ for a."""
    found = []
    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]
            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(ch.lower() not in 'abcdefghijklmnopqrstuvwxyz' for ch in piece)
                    guesses = words[form] * _case_variants(piece) * 2 ** min(swapped, 4)
                    found.append(Match(i, j, 'word', guesses, 'swapped' if swapped else ''))
                    break
    return found


def find_keyboard(password: str) -> list[Match]:
    """Four or more neighbouring keys from one row, either way: qwer, poiu, asdf, 7890."""
    found, low = [], password.lower()
    for i in range(len(low)):
        best = 0
        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i
                while j < len(low) and low[i:j + 1] in line:
                    j += 1
                best = max(best, j - i)
        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))
    return found


def find_repeats(password: str) -> list[Match]:
    """One character three or more times in a row: aaa, 1111, !!!."""
    found, i = [], 0
    while i < len(password):
        j = i
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            found.append(Match(i, j, 'repeat', char_kind(password[i])[1] * (j - i)))
        i = j
    return found


def find_years(password: str) -> list[Match]:
    """Four digits that read as a year from 1900 to 2039."""
    return [Match(i, i + 4, 'year', 140) for i in range(len(password) - 3)
            if password[i:i + 4].isdigit() and 1900 <= int(password[i:i + 4]) <= 2039]


# ------------------------------------------------------------------------------ TODO 3: sequences
def find_sequences(password: str) -> list[Match]:
    matches = []

    for i in range(len(password) - 2):
        kind, _ = char_kind(password[i])

        if kind not in ('lower', 'upper', 'digit'):
            continue

        direction = ord(password[i + 1]) - ord(password[i])

        if direction not in (-1, 1):
            continue
        if i> 0:
            prev_kind,_= char_kind(password[i - 1])
            if prev_kind == kind:
                if ord(password[i]) - ord(password[i - 1]) == direction:
                    continue

        j = i + 1

        while j < len(password):
            next_kind, _ = char_kind(password[j])

            if next_kind != kind:
                break

            if ord(password[j]) - ord(password[j - 1]) != direction:
                break

            j += 1

        if j - i >= 3:
            starts = 4 if password[i] in 'azAZ019' else (10 if kind == 'digit' else 26)
            guesses = starts * (j - i)

            if direction == -1:
                guesses *= 2

            matches.append(Match(i, j, 'sequence', guesses))

    return matches


def all_matches(password: str) -> list[Match]:
    found = find_words(password) + find_keyboard(password) + find_repeats(password) + find_years(password)
    found += find_sequences(password)
    if password in BREACHED:
        found.append(Match(0, len(password), 'breached', BREACHED[password]))
    return found


# ------------------------------------------------------------------------------ TODO 4: the cheapest cover
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    n = len(password)

    if n == 0:
        return 0.0, []

    best = [math.inf] * (n + 1)
    previous = [None] * (n + 1)

    best[0] = 0

    for i in range(n):
        if best[i] == math.inf:
            continue

        kind, size = char_kind(password[i])
        cost = best[i] + math.log2(size)

        if cost < best[i + 1]:
            best[i + 1] = cost
            previous[i + 1] = (i, None)

        for match in matches:
            if match.start != i:
                continue

            if match.end <= i or match.end > n:
                continue

            cost = best[i] + math.log2(match.guesses)

            if cost < best[match.end]:
                best[match.end] = cost
                previous[match.end] = (i, match)

    parts = []
    pos = n

    while pos > 0:
        step = previous[pos]

        if step is None:
            raise ValueError("Could not reconstruct password parts")

        start, match = step

        if match is not None:
            parts.append(match)
        else:
            _, size = char_kind(password[start])
            parts.append(Match(start, pos, 'brute force', size))

        pos = start

    parts.reverse()

    joined = []

    for part in parts:
        if (joined and part.kind == 'brute force'
                and joined[-1].kind == 'brute force'):
            joined[-1].end = part.end
            joined[-1].guesses *= part.guesses
        else:
            joined.append(part)

    return best[n], joined
# ------------------------------------------------------------------------------ TODO 5: the strength class
def classify(bits: float, breached: bool = False) -> str:
    if breached:
        return 'Weak'
    if bits >= 80:
        return 'Exceptional'
    elif bits >= 60:
        return 'Strong'
    elif bits >= 40:
        return 'Moderate'
    else:
        return 'Weak'


# ------------------------------------------------------------------------------ TODO 6: advice
def advice(report: Report) -> list[str]:
      tips = []

      if report.breached:
        tips.append("This password appears on the breach list. Change it.")

      if report.length < POLICY['min_length']:
        missing = POLICY['min_length'] - report.length
        tips.append(f"add {missing} more {'character' if missing == 1 else 'characters'}.")

      if report.strength in ('Weak', 'Moderate'):
        kinds = {part.kind for part in report.parts}

        word_length = sum(
            part.end - part.start
            for part in report.parts
            if part.kind == 'word'
        )

        if 'word' in kinds and word_length >= report.length / 2:
            tips.append("Avoid common dictionary words.")

        if any(part.kind == 'word' and part.detail == 'swapped'
               for part in report.parts):
            tips.append("Avoid look-alike character substitutions.")

        if 'year' in kinds:
            tips.append("Avoid using years.")

        if 'sequence' in kinds:
            tips.append("Avoid predictable character sequences.")

        if 'keyboard' in kinds:
            tips.append("Avoid keyboard patterns.")

        if 'repeat' in kinds:
            tips.append("Avoid repeated characters.")

      if not tips:
        if report.strength in ('Strong', 'Exceptional'):
            tips.append("Good work! Your password is strong.")
        else:
            tips.append("Try making your password longer.")

      return tips[:4]


# ------------------------------------------------------------------------------ putting it together (done)
def time_to_guess(bits: float, rate: float) -> str:
    """How long trying 2**bits guesses takes at rate guesses a second, in plain words."""
    seconds = 2 ** min(bits, 200) / rate
    for size, unit in [(31_557_600 * 1e6, None), (31_557_600, 'year'), (86_400, 'day'), (3_600, 'hour'),
                       (60, 'minute'), (1, 'second')]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'
            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'
    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)
    report = Report(len(password), naive, bits, classify(bits, breached), breached,
                    check_policy(password, username), parts)
    report.advice = advice(report)
    return report 
