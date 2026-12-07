# Code Gate

Automated pull request quality and security gate that runs before human code review. It catches common security risks, syntax errors, and missing test coverage, producing a structured `REVIEW.md` report and verification checklist.

## Automated Checks
1. **Secrets scan:** Detects API keys, private keys, tokens, and hardcoded credentials.
2. **Risky code patterns:** Flags `eval`/`exec`, `shell=True`, string-concatenated SQL, unsafe `innerHTML` or `localStorage` usage, floating-point currency variables, disabled TLS verification, and silent empty `catch`/`except` blocks.
3. **Syntax validation:** Verifies syntax for Python, JavaScript, and JSON files.
4. **Dependency audit:** Lists added or modified packages in `pom.xml`, `package.json`, `requirements.txt`, and `build.gradle` for manual verification.
5. **Test execution:** Runs your project's test suite when `--test-cmd` is configured.
6. **Diff size & test coverage alerts:** Warns on large pull requests (default > 400 added lines) and source code modifications without corresponding test changes.

## Verdict Levels
- **`DO NOT MERGE`:** One or more `BLOCK` issues found (fails CI).
- **`NEEDS YOUR REVIEW`:** Warnings found that require manual verification.
- **`NO AUTOMATED FINDINGS`:** Automated checks passed; proceed with manual review.

## Setup
1. Copy `.github/` and `code_gate/` into your repository root and push to `main`.
2. In GitHub, go to **Settings > Branches > Add branch protection rule** for `main`:
   - Enable **Require a pull request before merging** (set required approvals to `1`).
   - Enable **Require status checks to pass before merging** and select **Code Gate**.
3. If your repository has a test suite, pass `--test-cmd` in `.github/workflows/code-gate.yml`:
   ```yaml
   run: python code_gate/review.py --base origin/${{ github.base_ref }} --test-cmd "./mvnw test"
