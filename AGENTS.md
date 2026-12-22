# Repository agent rules

## Language

Reason, plan, and write internal notes in English, regardless of the language
used in the prompt. Write the final user-facing reply in the same language as
the user's prompt.

English is the project's only content language: code, comments, documentation,
user-facing text, UI copy, tests, and commit messages are written in English,
no matter the language of the prompt. Never add content in any other language
to the project's artifacts; the only exceptions are proper nouns and test
fixtures that deliberately exercise non-English characters.

## Writing for people

These rules cover every text a person reads: UI copy, notifications, the
README and the guides. Developer references may go into technical detail, but
they follow the same style.

You are the writer. What the user says about a text is information to work
from, never the text itself, unless they ask for their exact words.

Follow the workflow in the firmware's
[Writing for people](https://github.com/Cheerpipe/Open-Brew-by-Weight/blob/main/docs/UX_WRITING.md):
it says who reads each text, at what moment, and what to check before you finish.
`tests/test_writing.py` also catches semicolons, stiff phrases and sentences that
run too long. Fix the text, never the test.

### Decide what to say

Picture the reader at the moment they meet the text. Someone in the UI is
making coffee and glances at the screen between two steps. Someone in the
README knows software and is deciding whether this is worth installing.

Then answer one question: what does this person need in order to carry on?
Write the answer and stop.

- Lead with the action or the benefit, and join them when you can: "Pair the
  companion with your controller to open the Web UI here."
- Cut what the screen already shows, how it works inside, why it was designed
  that way, rare cases, and the opposite of what you just said.
- Keep what the reader would be upset not to know: data they will lose, steps
  they can't undo, water or heat, who can see their data, and anything the
  feature needs to work.
- If a detail matters only to a few people, put it in a guide.

### Fit the kind of text

| Text | What it must do |
| --- | --- |
| Label or button | Name the thing or the action in two to five everyday words. |
| Setting hint | Say what changes for the reader when it is on. One sentence, two at most, and none if the label is enough. |
| Status | Say what is happening, and what to wait for if there is something. |
| Empty screen | Say how to get the first item. |
| Error | Say what didn't work and what to do now. Never mention internals. |
| Confirmation | Say what will be lost. The button names the action. |
| README | In this order: what it does for you, how it looks, what you need, how to install it, where to read more. |
| Guide | Follow the order of the task, with one action per step. |

### Make it sound natural

- Give each sentence one idea. If it needs a semicolon, a parenthesis or a
  second colon, split it or cut it.
- Talk to the reader as "you", with active verbs and contractions.
- State a consequence outright, right where it matters: "Your next shot will
  be blocked."
- Avoid stock patterns such as "On: … Off: …", and fillers such as "on its
  own", "simply" and "at any time".

### Use one word for each thing

Two words for one thing make the reader wonder whether they are two things.
Pick the most specific word that is true. If a sentence covers both shots and
rinses, name both.

| Word | Use it for | Don't use |
| --- | --- | --- |
| shot | One espresso, from start to finish. You start, stop or pull a shot. | cycle, extraction, a brew, action |
| brew | Making coffee in general, as in "brew manually", and fixed names such as Brew by weight or the machine's brew button. | "brew" for a single shot |
| rinse | A short run of water without coffee. | flush |
| backflush | A rinse with the blind basket. | cleaning |
| cleaning | The guided cleaning with cleaner, start to finish. | cycle |
| activation | Any time the machine runs or someone tries to run it. Only in History, where shots, rinses and the rest share one list. | "activation" when you mean a shot |
| start, stop | Shots, rinses and cleanings. | activate, abort |
| turn on, turn off | The machine, the scale and settings. | enable, disable |
| blocked | A shot or rinse that isn't allowed to start. One already running is stopped. | rejected, aborted |
| paddle, brew button | The part of the machine people move or press. | activator, switch |
| machine | The espresso machine. | device |
| controller | The Open Brew by Weight unit inside the machine. | device, firmware, board |
| device | The phone, tablet or computer showing the UI. | client |
| preset, recipe | A preset is what you save and choose. Its recipe is the dose, the yield and the time. | one for the other |
| yield | The coffee in the cup, in grams. The target yield is what you aim for. | weight, goal |
| delete, clear, forget | Delete one record, clear a whole list, forget a scale, a network or a companion. | erase, remove |

### Revise before you finish

1. Remove each sentence in turn. If nobody would miss it, leave it out.
2. Check that the shorter text is still true. Never trade accuracy for brevity.
3. Read it aloud as if to a friend standing at the machine. Rewrite whatever
   sounds like a manual.
4. When a feature changes, rewrite its whole section. Never tack a sentence or
   a bullet onto the end.

### Examples

| Before | After | Why |
| --- | --- | --- |
| Not paired yet. The Web UI opens here once this companion is paired with the controller, which protects your password and sign-in on your network. | Pair the companion with your controller to open the Web UI here. | The screen shows the state, and the reason doesn't help anyone pair. |
| Connected, but La Marzocco asks the account to accept its latest terms; accept them in the La Marzocco app or on the controller | La Marzocco has new terms. Accept them in its app to continue. | The problem and the next step, one sentence each. |
| No scale connected. Your next start is blocked once with a warning; start again to brew manually. | No scale connected. Your next shot will be blocked. Start it again to brew manually. | "Start" isn't a thing people know. The consequence gets its own sentence. |
| Master switch that enables or disables Bluetooth connections to scales. When disabled, scale discovery stops and any connected scale disconnects. | Turn this off to brew without a scale. Shots won't stop by weight. | It describes the coffee, not the radio. |
| Shot history could not be cleared. Check Diagnostic → NVS for capacity and the last storage error. | Couldn't clear your shots. Try again, and check Diagnostic if it keeps failing. | It starts with something the reader can do. |

## Validation

Follow [the validation policy](VALIDATION.md) for every change, documentation
included:

- Classify the paths of your change with `./scripts/dev classify <paths>` and
  run `./scripts/dev validate <paths>`; never lower the risk. Read the
  `changed path outside requested scope` warnings: another session's edits are
  not covered by your gate.
- Run every gate the classified risk requires. A gate that cannot run (exit
  127, a missing tool, image or firmware checkout, no network for the R2/R3
  audit) is a failed gate: report it as failed, never as skipped, and prepare
  the dependency explicitly (`uv sync --frozen`, `npm ci`,
  `./scripts/dev image`) instead of lowering the risk.
- Findings are fixed in the code, never silenced: do not add `noqa`,
  `type: ignore`, `nosec`, `pragma: no cover`, `eslint-disable`,
  `stylelint-disable`, `prettier-ignore`, `shellcheck disable`,
  `hadolint ignore` or any other inline switch, and do not add ignore lists,
  per-file ignores, exclusions, mypy overrides or lower thresholds to any tool
  configuration. Do not rewrite code only to hide it from a checker. If a fix
  seems impossible or very costly, stop and explain the tradeoff to the user
  before touching any configuration.
- Tests run offline in the test image; never make a test install packages or
  reach the network. A new dependency is pinned in `pyproject.toml` and
  `uv.lock` (Python, at the version the image's Alpine package ships) or
  `package.json` and `package-lock.json` (web tooling).
- The companion ships with the firmware and its Home Assistant integration:
  keep `tests/fixtures` byte-identical to the firmware's files, and say in the
  report which firmware change a link or relay change follows. R3 changes are
  not done until their manual evidence (pairing with a real controller) is
  recorded.
- Report the gate's run id (`artifacts/runs/<run-id>/summary.json`) with the
  change.
