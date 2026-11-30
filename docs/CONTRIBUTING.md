# Contributing to LAN Atlas

Thank you for contributing to **LAN Atlas**. For local environment setup and `.env` instructions, see `docs/contributor-setup.md`.

All contributions must follow the conventions and pull request rules below.

## Branch Naming Standard

**Format:** `type/short-description`

* Use **lowercase only**.
* Separate words with **hyphens (`-`)**, never underscores (`_`) or spaces.
* Keep descriptions short and clear.
* Start with an approved `type` prefix.

**Examples:**

* `feat/local-lan-scanner`
* `fix/agent-token-hashing`
* `docs/naming-conventions-and-standards`

## Commit Message Standard

**Format:** `type: what changed`

* Use **lowercase** for the `type` and description (except proper nouns or acronyms).
* Write in the **present tense** (for example, `add`, `fix`, `update` — not `added`, `fixed`, or `updated`).
* Omit a trailing period on the subject line.

**Examples:**

* `feat: add arp subnet discovery scan`
* `fix: handle empty hostname in device payload`
* `docs: add naming conventions and standards`

## Pull Request Title Standard

**Format:** `[type] what changed`

* Put the approved `type` in square brackets.
* Use lowercase and present tense matching the commit style.

**Examples:**

* `[feat] add arp subnet discovery scan`
* `[fix] handle empty hostname in device payload`
* `[docs] add naming conventions and standards`

## Approved Types

| Type | Use For |
| :--- | :--- |
| `feat` | New feature |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `style` | Formatting or lint changes (no logic change) |
| `refactor` | Code change without feature or fix |
| `test` | Adding or updating tests |
| `chore` | Tooling, dependencies, or configuration |
| `ci` | CI/CD workflow changes |
| `build` | Build system changes |
| `perf` | Performance improvement |

## Pull Request and Merge Rules

* Fill out `.github/pull_request_template.md` when opening a pull request.
* Link the related issue in the PR description using `Closes #<issue-number>`.
* Require at least **1 approval** before merging.
* **No self-merge** — do not approve or merge your own pull request.

---

*Commit message conventions adapted from [Conventional Commits 1.0.0](https://www.conventionalcommits.org/), licensed under [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). Pull request template and contributor guidelines adapted from [GitHub Docs](https://docs.github.com/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).*
