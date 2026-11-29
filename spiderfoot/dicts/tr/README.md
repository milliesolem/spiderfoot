# Turkish word lists

These files are read by `SpiderFootHelpers.dictionaryWordsFromWordlists()`
(`turkish`) and `SpiderFootHelpers.humanNamesFromWordlists()`
(`turkish-names`). Both are on by default. Modules such as sfp_names,
sfp_accounts and sfp_binstring use them to tell ordinary Turkish words from
personal names.

| File | Entries | Contents |
|------|---------|----------|
| `turkish.dict` | 35,497 | Turkish dictionary words, lowercase, one per line |
| `turkish-names.dict` | 6,044 | Turkish given names, capitalised, one per line |

Both files were built on 2026-11-29 by script and have not been edited by hand.

## Sources and licences

### `turkish.dict`: Zemberek-NLP lexicon, Apache License 2.0

- Project: Zemberek-NLP, https://github.com/ahmetaa/zemberek-nlp
- Revision: `4ff1701951f6c145813da2f24da1a758c1028874`, the last commit that
  touched `morphology/src/main/resources/tr/` (2026-11-28)
- Files used, all from `morphology/src/main/resources/tr/`:
  - `master-dictionary.dict`: the main lemma lexicon
    (sha256 `a3eb2fe74709e97dc0cddabf9a1f2fa1190bf14391527bf96af35e775d71562a`)
  - `non-tdk.dict`: lemmas that are not in the TDK dictionary
    (sha256 `ac3d1ebbd68a4194ef40720fa70ecccd0f36bbbd8bbe77e4439740f6f0f92e08`)
  - `first-10K`: the 10,000 most frequent tokens of Zemberek's corpus. It
    adds common inflected forms such as "olarak", "haberler" and "hakkında"
    (sha256 `0264f2f84424c160cc3e85578092011040038b782c8f6df92d53c1359f32b414`)
- Copyright 2018 Ahmet A. Akın, Mehmet D. Akın. Licensed under the Apache
  License, Version 2.0. See `NOTICE-zemberek` (the project's licence notice)
  and `LICENSE-Apache-2.0.txt` (the licence text).
- Changes (Apache-2.0 §4(b)): the files were reduced to a plain word list.
  Morphology annotations (`[P:Noun; A:...]`) and punctuation entries were
  dropped. Only entries made entirely of lowercase Turkish letters
  (`a-z ç ğ ı ö ş ü â î û`) were kept, so multi-word entries and every
  capitalised token in `first-10K` are left out, since capitalised tokens are
  mostly proper nouns. Lists were merged, deduplicated and sorted.
- Common personal names were then removed (332 words, then 121 more), as
  described under "Words that are also names" below.

### `turkish-names.dict`: Wikidata (CC0) and Zemberek-NLP (Apache License 2.0)

- 1,988 names come from Wikidata (https://www.wikidata.org/), whose
  structured data is released under CC0 1.0
  (https://creativecommons.org/publicdomain/zero/1.0/). The SPARQL queries
  were run on https://query.wikidata.org/ on 2026-11-29:
  1. Items that are a given name (Q202444), male given name (Q12308941),
     female given name (Q11879590) or unisex given name (Q3409032), with
     language of work or name (P407) Turkish (Q256). The query took the
     item's native label (P1705) and fell back to its Turkish label.
  2. Items of the same classes whose native label (P1705) is in Turkish.
  3. Given-name items for frequent Turkish names that have no Turkish P407
     statement: Abdullah (Q307578), Hanife (Q5648209), Asel (Q57656020),
     Azra (Q6471738), Lina (Q1873288) and Alya (Q4738567).
- The remaining names come from Zemberek-NLP's `person-names.dict`, at the
  same revision and under the same licence as above
  (sha256 `00b2f12693c6663b51a22694c846ab3d8f654c175fc5c9492fd04efd16c95072`).
  The morphology annotations were dropped.
- Only single-word names were kept: one capital Turkish letter followed by
  lowercase Turkish letters. Names in other scripts and multi-word labels
  were left out. The lists were merged, deduplicated and sorted.

## Words that are also names

SpiderFoot's English dictionary shares no entry with `ispell/names.dict`,
and it leaves out surnames such as "smith". Most Turkish surnames are
ordinary words (Yılmaz, Şahin, Kaya, Demir, Çelik), and so are many given
names (Deniz, Umut, Bahar). If they stayed in the dictionary, sfp_names
would never report "Ayşe Yılmaz" or "Çağla Şahin" as names.

`turkish.dict` therefore leaves out a word when it is the given name (P735)
or family name (P734) of at least 30 people with Turkish citizenship (P27,
Turkey Q43) in Wikidata (CC0). The counts were queried on 2026-11-29 for
every Wikidata given-name and family-name item whose Turkish spelling is
also a dictionary word. The family-name items are family name (Q101352)
items with P407 Turkish, or a Turkish native label. Rarer collisions stay
in the dictionary, for example the surname "Örnek" with 17 bearers, and
"su" and "gün". This removed 332 words, among them "yılmaz", "şahin",
"kaya", "deniz", "ışık", "güzel" and "küçük". `turkish-names.dict` is not
affected.

The Turkish list must also not hide names on pages in other languages.
`turkish.dict` therefore also leaves out every word that, in any of the
lookup forms described under "Case folding", is a first name in
`ispell/names.dict` and is not already a word in the English, German,
French or Spanish list. Otherwise loading Turkish would stop sfp_names
from reporting "Frank Miller", "Martin Lewis" or "Kim Wexler". This
removed 121 words, among them "adam", "alan", "anne", "frank",
"kent", "kim", "martin", "park", and also the common words "ama",
"olan" and "ona". Names that another default list already contains, such
as "ben" and "dan", stay. The unit test
`test_dictionaryWordsFromWordlists_turkish_does_not_hide_first_names`
checks this rule.

## Case folding

The loader folds entries with Turkish rules ("İ" → "i", "I" → "ı"), so
"İsmail" is stored as "ismail" and "Işıl" as "ışıl". Most callers lowercase
text with `str.lower()`, which turns "I" into "i" and "İ" into "i" plus a
combining dot. So the loader also stores the forms those callers produce for
each entry and for its capitalised spelling ("Işık" → "işık"). A lookup
then matches whichever way the caller folds. `SpiderFootHelpers.turkishLower()`
is the correct Turkish lowercasing for new code.

## Packaging

If SpiderFoot is ever built as a wheel or sdist, `spiderfoot/dicts/tr/*`
must ship as package data, like `spiderfoot/dicts/ispell/*`.
