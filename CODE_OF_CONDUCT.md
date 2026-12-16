# Code of Conduct

**The short version:** Be kind, be vendor-neutral, share what you know, and respect everyone's privacy. We're a free, volunteer-run cloud-security community—keep it a place where every member, from first-week learner to twenty-year practitioner, feels welcome.

---

## 1. Where This Applies

This Code of Conduct covers every CSOH-organized space, including:

* The weekly Friday Zoom session (presentations, Q&A, chat, breakouts)
* The CSOH mailing list and any email correspondence with organizers
* The GitHub repository—issues, pull requests, discussions, and code review
* Any side channel, working group, or event that uses the CSOH name

It also applies to public conduct that materially affects the community (for example, harassing a CSOH member on another platform).

---

## 2. Overarching CSOH Principles

### Expected Behavior

* **Be welcoming and inclusive.** People join CSOH from every career stage and background. There are no dumb questions.
* **Be respectful.** Disagree on the technical merits without attacking the person.
* **Stay vendor-neutral.** Share what works and what doesn't—no sales pitches, no veiled marketing, no putting down competitors. Disclose your employer when it's relevant.
* **Share knowledge generously.** If you've solved something, write it up, drop a link, or volunteer to present.
* **Respect privacy.** Don't record, screenshot, or repost what someone said in a session without their explicit permission. Some sessions are recorded, and a participant stays named on the recording only if they agree.
* **Credit your sources.** When you bring a tool, paper, or technique, link to the original author.
* **Help moderate.** If something feels off, flag it—to an organizer in private, or via email.

### Unacceptable Behavior

* Harassment of any kind—sexual attention, slurs, intimidation, stalking, sustained disruption.
* Discrimination based on race, ethnicity, gender identity or expression, sexual orientation, age, disability, religion, national origin, or any other protected characteristic.
* Doxing—publishing someone's private contact info, employer details, or location without consent.
* Recording or republishing meeting content (chat, video, audio, screenshots) without explicit consent from the people involved.
* Vendor pitches and recruiting spam. Genuine technical discussion of products is fine; sales calls and bulk recruiter DMs to members are not.
* Sharing illegal or harmful material—exploit code targeting systems you don't own, malware, stolen credentials, CSAM, etc.
* Astroturfing or sockpuppeting—pretending to be an unaffiliated user when promoting a product or position.
* Bad-faith engagement—trolling, derailing, sealioning, or repeatedly ignoring moderator guidance.

### Hands-On Security Content

CSOH is a security community—we discuss exploits, attacker techniques, and breach reconstructions. That's expected and welcomed. The line is:

* **OK:** Public CVEs, post-mortems, CTF write-ups, lab environments, defensive techniques, ATT&CK mappings.
* **Not OK:** 0-days against systems you don't have authorization to test, weaponized payloads aimed at real targets, leaked credentials or data from a real breach.

If in doubt, ask an organizer before sharing.

---

## 3. AI Policy

AI tools (chat assistants, coding agents, autocomplete, etc.) are welcome. They are tools. **You are still the author.**

### Expectations

* **Human in the loop.** Read and review everything the tool produced before you ask maintainers to review it. Do not open PRs, issues, or review comments that are unexamined machine output.
* **You own the change.** You must understand what you submitted well enough to explain it and answer questions in review. If you cannot defend a line, do not ship it.
* **No slop.** Unverified, low-quality, or drive-by bulk output wastes scarce maintainer time and is not an acceptable contribution. Prefer small, focused changes that are worth more to the project than they cost to review.
* **Transparency (encouraged).** If a contribution was substantially tool-assisted, note it in the PR description or a commit trailer—preferring model and effort/reasoning level when known:

  ```text
  Assisted-by: <model> (<effort>)

Examples: Assisted-by: Claude Sonnet 4 (high), Assisted-by: Copilot (a bare tool name is fine when the rest is unknown).

Not Allowed
Unattended bots or autonomous agents that open or update PRs, issues, or review comments without a human approving each action.

Using AI to "claim" good first issue work end-to-end without learning the codebase. Those issues exist so people can grow; fully automating them skips the point.

License and Copyright
You are responsible for ensuring you have the right to contribute the material under this project's license. Regenerating copyrighted material with a tool does not make it free to relicense. Do not submit content you are not allowed to contribute.

4. Pull Request (PR) Policy
Tooling does not lower the bar—tests, style, scope, and repository contributing guidelines apply equally to all submissions.

Contributor Standards
Small, focused PRs. Submit one logical change per PR rather than drive-by bulk churn.

Verify before opening. Run local tests, linters, and checks before requesting review, and write your own PR description explaining what changed, why, and how it was verified.

Respect scarce review capacity. Ensure the value of the change outweighs the time required for maintainers to review it.

Maintainer Handling of Non-Compliant PRs
Maintainers should respond consistently when a contribution appears non-compliant (unreviewed tool dump, extractive bulk churn, automated good first issue farming, etc.):

Request changes: Ask the author to justify why the change is valuable enough to review and point them to Section 3: AI Policy.

Close off-track PRs: Close the PR if it is clearly off-track and not moving toward a reviewable, high-value change (or leave it closed if the author does not meaningfully address the request). Prefer closing over endless debate on extractive threads.

Escalate repeated abuse: On a second clear violation from the same account, escalate to repository admins to restrict the account from opening further PRs (via GitHub block or interaction limits as appropriate).

Whether a change is worth the review cost is a maintainer judgment call. The goal is to protect scarce review time while staying open to contributors who will learn, shrink the diff, and raise the value of the contribution.

5. Reporting and Enforcement
How to Report
If you experience or witness a Code of Conduct violation, please tell us. Reports are handled confidentially by the organizers.

Email: <admin@csoh.org>

Live: Reach an organizer directly during a Friday Zoom session if email isn't practical.

Please include:

What happened, when, and where (Zoom session date, GitHub thread URL, etc.)

Who was involved (handle, email, full name—whatever you have)

Any screenshots, logs, or links that help establish the facts

What outcome you're hoping for (e.g., a private warning, removal, or just a record)

Enforcement
Organizers will review every report and decide on a response, which may include:

A private conversation and clarification of expectations

A formal warning

Temporary or permanent removal from a Friday Zoom session

Removal from the mailing list

Loss of contributor access on GitHub

Reporting illegal conduct to the relevant authorities

Organizers themselves are held to this Code. Reports about an organizer go to a different organizer, or to admin@csoh.org.

Protection for Reporters
We will not retaliate against anyone who reports a Code of Conduct issue in good faith. False or malicious reports are themselves a Code of Conduct violation.

6. Attribution
This Code of Conduct is distributed under CC BY 4.0.

Community standards and enforcement structure adapted from the Contributor Covenant v2.1
(by Coraline Ada Ehmke, CC BY 4.0) and the CSOH Code of Conduct.

AI and pull request policy adapted from the highlight.js AI-Assisted Contributions documentation
(highlightjs/highlight.js), which is in turn adapted from the LLVM AI Tool Use Policy (CC BY 3.0)
and the Fedora Project Policy on AI-Assisted Contributions (CC BY 4.0).
