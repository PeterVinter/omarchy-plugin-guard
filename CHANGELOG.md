# Changelog

## 0.1.4

Fixes the Medium finding from the review of 0.1.3 (`scanner.py`, the comparison against a verified commit).

- **The comparison baseline is fetched under the same budget as the scan.** `diff_since` fetched the verified commit with no limit at all, so a huge history behind that commit could fill the disk. The fetch now runs under the same disk budget, CPU and file-size limits and timeout as the clone, and the tree of the baseline commit is checked against the same file and size limits before it is diffed. If any of that is refused, the scan still finishes and shows its verdict; only the comparison reports why it could not be made.
- **The diff is read in bounded pieces.** `git diff` and `git diff --numstat` were read completely into memory before the 3000-line display cap was applied. They are now read from a pipe, and git is killed when 8 MB of the diff (2 MB of the file list) has been read. The result says so (`cut`), cuts the text back to its last complete line, and the summary tells you the counts and the "new" marks are incomplete, instead of presenting a partial diff as the whole change.
- Tests: the baseline fetch has a disk budget; the baseline tree is checked; a refused baseline fails the diff but not the scan; a large diff is cut and says so; an endless diff is stopped at the cap; a diff under the cap is read whole; a failing git is reported. All seven fail on 0.1.3.

## 0.1.3

- **A password manager or keyring named alone is a medium finding, not a high one.** `gnome-keyring`, `libsecret`, `kwallet`, `Bitwarden` and `1Password` used to be "touches credentials, keyrings or browser profiles" (high) wherever the word appeared, so a catalog entry for a password manager, or a list of secrets to mask, made a plugin DANGER. They are now a medium `sensitive-name` ("Names a password manager or keyring"). The same names as part of a path (`~/.config/Bitwarden`, `/usr/bin/kwalletd6`, `gnome-keyring/`) and everything that reaches a store (`~/.ssh`, `~/.gnupg`, `~/.local/share/keyrings`, `secret-tool`, `org.freedesktop.secrets`, browser profiles, `Login Data`, `~/.config/gh/hosts` and the rest) stay high.
- **`eval` and a write outside the plugin's folder, in a test file the plugin never references, are medium, not high.** `eval(...)`, `new Function(...)` or a write outside the plugin's folder (a symlink into a temporary folder, a script written for the test to run) in a test file (a `test/`, `tests/`, `__tests__/` or `spec/` folder, or a name like `model.test.js`, `a_test.py`, `test_a.py`) is not run by the plugin unless something loads it. When the file's name, or the path of a folder above it, appears nowhere in the plugin's code (comment lines do not count; a quoted `"test"` or `test/` does), the finding is medium and its title says so. Only the `eval` and `write-outside` rules are lowered. Everything else in a test file (`curl | sh`, `sudo`, writes outside the folder, sockets, persistence) keeps its severity, and a test file that a `Process` command, a `Loader`, an `import` or a script names (a `tools/check.py` that runs `tests/`, say) keeps both high. The marketplace baseline is unaffected: this is Plugin Guard's own verdict.
- **Defining a function called `eval` or `exec` is not calling it.** `def eval(self, code)`, `async def exec(...)`, `function eval(code) {}` and `function load(chunk)` (Lua) no longer count as "evaluates code from a string"; neither do `obj.eval(...)` and `self.exec(...)`, which were already skipped. A call on the same line still counts (`def eval(self, c): return eval(c)` is high), and a definition cannot hide a base64 decode next to an `exec(` call. Found on a bridge class with an `eval` method that gave a catalog plugin 18 false high findings.
- **The tree budget is counted as the listing streams in.** Fixes the Medium finding from the review of 0.1.2. `check_tree_budget` used to capture the whole recursive `git ls-tree` listing into a temporary file and read it into memory before counting, so a repository with a huge tree could still fill the temporary storage or memory. It now reads the listing from a pipe in chunks, counts files and bytes as they arrive, and kills git (under the same CPU and file-size limits and timeout as other git calls) the moment the file count, the byte total or a single entry passes its limit.
- **Install checks the budget before it checks out.** Fixes the Low finding from the same review. `do_install` cloned and then checked out the commit to install with only the disk-size budget. It now clones without a checkout, checks the tree of that exact commit against the same file and size limits as a scan, and only then checks it out; a refused install leaves nothing in the staging folder.
- Tests: two new cases for the name rule, eight for the test-file rule and three for definitions (the loopholes: a referenced file, a folder reference, a name in a comment, a name in code, only `eval` and `write-outside` lowered, both rules together, the write rule outside a test file; for definitions: the definition forms, a call next to a definition, a definition next to a base64 exec). The version in `scanner.py` is 0.1.3 too. Four more for the tree budget (an endless listing and an endless entry are stopped while streaming, the listing is not written to a temporary file, install is refused before any checkout).

## 0.1.2

Fixes the Low finding from the review of 0.1.1: the scan's resource limits started only after the Git checkout.

- **A storage and process budget applies while the repository is fetched.** Each git call that writes untrusted content (clone, checkout, and the clone made when installing) runs in its own process group with a CPU-time limit (120 s) and a per-file size limit (150 MB), and is killed as soon as the scan's folder holds more than 250 MB or the 180 s time limit passes. Anything git left running is killed with it.
- **The clone no longer checks out files.** `git clone --no-checkout` fetches the history; then the size of the tree is read from the tree objects (`git ls-tree -r -l`) and the checkout starts only if it holds at most 20,000 files and 120 MB. A larger repository is refused before any file is written, with a new error, "The repository is too large to scan safely" (`too-large`), and nothing is left in `/tmp`.
- The scan, the verdicts and the rules are unchanged. The version in `scanner.py` is 0.1.2 too.
- Tests: eight new cases in `tests/test_scanner.py` (tree over the byte or file budget, no checkout when refused, git killed while writing past the disk budget, the whole process group killed, the timeout, the file-size limit).

## 0.1.1

Listing and documentation only; the plugin's scanning, verdicts and install behavior are unchanged.

- **A short description.** The manifest description, shown on the marketplace card, is now: "Know what an Omarchy plugin can do before you install it: a safe, caution or danger verdict."
- **A new preview image.** `preview.png` is now a 1920x1080 poster with three real verdicts (Danger, Caution and Safe) in three Omarchy themes, built from the existing screenshots.
- **README first screen.** A one-line pitch, the new image and a short "Why you will want it" list before the details.
- The version in `scanner.py` is 0.1.1 too.

## 0.1.0

First release.
