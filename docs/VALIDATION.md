# Validation

Local environment: Linux, Python 3.13.5, cryptography 46.0.4 (preinstalled, older than production requirement). The local dependency index could not provide 51.x. All local checks use synthetic data only. Distribution metadata requires `cryptography>=51.0.0,<52`, and remote CI must install this range and run the full suite before release. Local fallback smoke uses an isolated working directory and a virtual environment with existing system packages; it does **not** validate the production dependency set. Normal CI smoke creates a fresh venv and installs dependencies, and runs `pip check`.

70 unit/regression tests passed locally, with 300 randomized single-bit mutations, truncations, 500 randomized CIDR containment cases versus an enumerating oracle, and an independent RFC4251-style wire encoder. One additional interoperability test is skipped locally because `ssh-keygen` is absent; required on Ubuntu CI. Coverage.py combined line/branch coverage rounded to 99% on the original 70-test run. No external audit. The test results are not evidence of production SSH authorization.

Run `python -m unittest discover -s tests -v`. For coverage `python -m coverage run --branch --source=ssh_cert_fence -m unittest discover -s tests` then `python -m coverage report -m`.

Expected synthetic outcomes: baseline audit 0, healthy rotation compare 0, insecure compare 11 findings. The test suite exercises all 12 rule IDs. CI uses Ubuntu, Windows and macOS with Python 3.11–3.13. Remote results and release are pending until repository creation and push.
