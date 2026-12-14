# Egyptian Arabic SMS evaluation set

Status: v0, started 2026-12-11. This is a seed, not a finished holdout.

## Why this exists

The previous fixed test set lived only in ephemeral agent storage and was destroyed when that
storage was rebuilt. Every round that used it is now uncomparable to anything. This set is stored in
Kazem's Google Drive and in the repo from the first item, so that cannot happen again.

## Rules

1. Real text only. Every item is a message wording that a public source quotes, with the source URL
   recorded. Nothing here is generated, translated or paraphrased by us.
2. Fidelity is recorded honestly. `quoted_full` means the source gives the whole message.
   `quoted_fragment` means the source quotes the operative line of a longer message. Fragments are
   kept because they are still real wording, but they must be reported separately in any score.
3. Label comes from the source. An item is `malicious` only when the source presents it as a scam,
   or when the impersonated brand itself warns about that exact wording. We do not invent labels.
4. No message from PhishScope's own users. Ever. That was decided and it stays decided.
5. Additive only. Items are never edited or relabelled after publication; corrections are new items
   plus a note in CHANGELOG.

## Schema

```
id           string, eg-NNNN
text         string, the message as the source quotes it
label        malicious | benign
category     wrong_transfer | reward_points | account_update_lure | prize_fee | urgency_threat | other
fidelity     quoted_full | quoted_fragment
source_url   string
source_title string
source_date  string, publication date as shown by the source
provenance   short note on how the source presents the text
collected_at ISO timestamp
```

## What v0 has, and what it does not

- 6 items, all malicious, all Egyptian Arabic, all with a public source.
- 1 full message, 5 fragments.
- Zero benign items. Benign Egyptian Arabic SMS from public sources is the hard part: banks and
  wallets do not publish their own notification wordings. Candidate routes for the next pass are
  published customer-notification examples in bank FAQ pages, telecom top-up confirmation wordings
  shown in app-store screenshots or help pages, and court or regulator documents that quote a
  legitimate message. Until real benign items exist, this set can only measure recall, never false
  alarms, and any report must say so.

## Scoring rules for rounds

- Report recall on `quoted_full` and on `quoted_fragment` separately.
- Never mix this set into training, in any form, including as augmentation.
- A round that changes the model or the rules must report this set before and after.
