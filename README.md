# Peze!

Peze is a tool I made that checks pull requests for security problems and mistakes before a person has to review them. It writes up everything it finds in a `REVIEW.md` report!

## What it checks
* Secrets like API keys or passwords left in your code (it checks all your text files, not just code!)
* Risky code, like `eval`, unsafe `innerHTML`, or commands that could let someone inject stuff
* Syntax errors in Python, JavaScript, and JSON files
* New dependencies you added, so you can double-check they're real
* Your test suite, if you set one up
* Really big pull requests, and code changes with no test changes

## How to Use
Copy the `.github` and `code_gate` folders into your repo and push to `main`. Then in GitHub, go to **Settings > Branches** and add a protection rule for `main` that requires a pull request before merging and requires the **Code Gate** status check to pass.

If your project has tests, you can add `--test-cmd` in `.github/workflows/code-gate.yml` like this:
```yaml
run: python code_gate/review.py --base origin/${{ github.base_ref }} --test-cmd "./mvnw test"
```
The test command runs without a shell, so no pipes or redirects — just one command!

Peze's own workflow uses `--test-cmd "python -m unittest discover -s tests"` to run peze's tests, so swap that out for your own test command or take it out if you don't have tests yet.

## What the results mean
* **DO NOT MERGE** — it found something serious, fix that first!
* **NEEDS YOUR REVIEW** — it found warnings that a person should look at
* **NO AUTOMATED FINDINGS** — the automatic checks passed, now a person can review it
