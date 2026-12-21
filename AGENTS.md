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

This applies to every text a person reads: UI copy, the README and the guides
in `docs/`. Developer references such as `VALIDATION.md` and
`docs/how-it-works.md` can go into technical detail, in the same plain style.

Know who is reading:

- **In the UI**, coffee lovers, many of them geeks, who want to make coffee
  and not wrestle with a system. They read a text because they are about to do
  something or because something went wrong.
- **In the README and the guides**, people who know their way around software
  and also came for the coffee. They want a simple project and clear
  information, without every detail behind it.

Before writing, ask where the reader is and what they need at that moment.
Write that and stop.

- Tell people what they can do or what will happen, in words they would use
  themselves. Skip what the screen already shows.
- Put one idea in each sentence. Don't use semicolons, and don't pack extra
  facts into parentheses or after a colon.
- Leave out how it works inside, why it was built that way and rare cases.
  Mention a limit only where it changes what the reader does.
- Always keep what protects the reader: anything that can't be undone, loses
  data, affects the machine or exposes a password.
- In an error, say what happened and then what to do about it.
- In a setting, say what people get by turning it on. Explain "off" only when
  it isn't simply the opposite.
- Open the README with what the project does for you, what you need and how to
  install it. Move the details to `docs/` and link to them.
- When a feature changes, rewrite its whole section and remove what is no
  longer needed. Never tack on another sentence or bullet.
- Treat the user's explanation in a prompt as background, not as the final
  text, unless they ask for those exact words.

Finally, imagine saying it to a friend standing at the machine. If it sounds
odd, write it again.

| Instead of | Write |
| --- | --- |
| Not paired yet. The Web UI opens here once this companion is paired with the controller, which protects your password and sign-in on your network. | Pair the companion with your controller to open the Web UI here. |
| Connected, but La Marzocco asks the account to accept its latest terms; accept them in the La Marzocco app or on the controller | La Marzocco has new terms. Accept them in its app to continue. |
| To delete shots, activations or the log history, unlock Admin in the Web UI: delete one record from Stats or History, clear a whole list in Admin, and delete the log history in Diagnostic through this companion. What you delete there goes from here too. | Delete shots and logs from the Web UI, with Admin unlocked. They are removed here too. |
| Shots made while the companion was off are copied when it is back, as long as the controller still has them. | If the companion was off, it catches up when it's back, with up to your last 1,000 shots. |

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
