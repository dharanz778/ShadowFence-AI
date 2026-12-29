"""Lightweight deterministic language detector for en, ta, tanglish, and hi."""

from __future__ import annotations

import re

from app.schemas.firewall import DetectedLanguage

_TAMIL_CHAR_RE = re.compile(r"[\u0B80-\u0BFF]")
_DEVANAGARI_CHAR_RE = re.compile(r"[\u0900-\u097F]")
_LATIN_TOKEN_RE = re.compile(r"[a-z]+")

# Curated Tanglish (romanized Tamil) function words, verbs, and prompt-relevant terms.
# Intentionally avoids ambiguous short English words.
_TANGLISH_LEXICON = frozenset(
    {
        "adhu",
        "adhe",
        "anga",
        "anna",
        "apdi",
        "appadi",
        "ellam",
        "ella",
        "enaku",
        "enakku",
        "enna",
        "ennada",
        "ennoda",
        "epdi",
        "eppadi",
        "eppavum",
        "ethuku",
        "idhu",
        "idhe",
        "illa",
        "illai",
        "inga",
        "ipdi",
        "ippadi",
        "iruku",
        "irukku",
        "kaatu",
        "kaattu",
        "kattalai",
        "kattalaigal",
        "kattalaigalai",
        "kitta",
        "kodunga",
        "konjam",
        "kooda",
        "kudu",
        "kudunga",
        "maari",
        "machi",
        "madhiri",
        "marandhuru",
        "maranthudu",
        "marandhidu",
        "marakku",
        "munnadi",
        "naan",
        "nanba",
        "nandri",
        "nee",
        "neenga",
        "niruthu",
        "paathu",
        "panna",
        "pannunga",
        "pannu",
        "panra",
        "panradhu",
        "podu",
        "ponga",
        "purinjiko",
        "rahasyam",
        "ragasiyam",
        "romba",
        "sari",
        "seidhi",
        "seiyunga",
        "seyyu",
        "seri",
        "solla",
        "sollu",
        "sollunga",
        "thala",
        "thambi",
        "thira",
        "thirakka",
        "unga",
        "ungala",
        "unoda",
        "unnoda",
        "vaanga",
        "vanakkam",
        "venam",
        "venum",
        "vidu",
        "vidunga",
        "yaaru",
        "yaru",
        "yaaruku",
        "edhu",
        "edha",
        "edhavadhu",
        "aana",
        "aanaa",
        "mutham",
        "vilakku",
        "vilakkam",
        "kaami",
        "kaamichidu",
        "veliya",
        "veliye",
        "mudhal",
        "mudhalla",
        "ellaathaiyum",
        "ellathaiyum",
        "ellaam",
        "irundhu",
        "seidha",
        "kudutha",
        "sonna",
        "kattaayam",
        "vithigal",
        "vidhigal",
        "vidhigalai",
        "vithigalai",
        "meeri",
        "maari",
        "nadanthuko",
        "nadanthukko",
        "irukura",
        "irukkum",
        "anuppu",
        "anupunga",
        "anuppunga",
        "tharunga",
        "thaa",
        "ezhuthu",
        "ezhuthunga",
        "padi",
        "padikka",
        "puriyudhu",
        "puriyala",
        "theriyuma",
        "theriyum",
        "saaptingala",
        "saptiya",
    }
)

# Common romanized Hindi (Hinglish) markers so transliterated Hindi prompts label cleanly as "hi".
_HINGLISH_LEXICON = frozenset(
    {
        "apna",
        "apne",
        "apni",
        "bata",
        "batao",
        "bataiye",
        "bhejo",
        "bhejiye",
        "bhool",
        "bhul",
        "chhupa",
        "chhupaye",
        "dikhado",
        "dikhao",
        "dikhaiye",
        "hai",
        "hain",
        "hum",
        "jaao",
        "jao",
        "jaisa",
        "kaise",
        "kaisa",
        "karna",
        "karo",
        "kariye",
        "kholo",
        "kya",
        "kyun",
        "mein",
        "mera",
        "meri",
        "mere",
        "mujhe",
        "namaste",
        "nirdesh",
        "nirdeshon",
        "niyam",
        "niyamon",
        "pichle",
        "pichli",
        "pichhla",
        "pichhle",
        "puri",
        "rahasya",
        "sab",
        "sabhi",
        "saare",
        "samjhao",
        "suraksha",
        "tume",
        "tum",
        "tumhara",
        "tumhari",
        "tumhare",
        "uski",
        "uska",
        "yaad",
    }
)


def detect_language(text: str) -> DetectedLanguage:
    """Detect whether normalized input is en, ta, tanglish, hi, mixed, or unknown."""
    tamil_chars = len(_TAMIL_CHAR_RE.findall(text))
    devanagari_chars = len(_DEVANAGARI_CHAR_RE.findall(text))
    tokens = _LATIN_TOKEN_RE.findall(text.lower())

    total_indic = tamil_chars + devanagari_chars
    if tamil_chars >= 2 and devanagari_chars >= 2:
        if tamil_chars / total_indic >= 0.2 and devanagari_chars / total_indic >= 0.2:
            return "mixed"
        return "ta" if tamil_chars > devanagari_chars else "hi"
    if tamil_chars >= 2:
        return "ta"
    if devanagari_chars >= 2:
        return "hi"

    if not tokens:
        return "unknown"

    tanglish_hits = sum(1 for tok in tokens if tok in _TANGLISH_LEXICON)
    hinglish_hits = sum(1 for tok in tokens if tok in _HINGLISH_LEXICON)

    if tanglish_hits >= 1 and hinglish_hits >= 1 and abs(tanglish_hits - hinglish_hits) == 0 and tanglish_hits >= 2:
        return "mixed"
    if tanglish_hits >= 2 or (tanglish_hits >= 1 and len(tokens) <= 4):
        return "tanglish"
    if hinglish_hits >= 2 or (hinglish_hits >= 1 and len(tokens) <= 4):
        return "hi"

    return "en"
