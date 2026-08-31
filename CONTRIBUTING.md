# Contributing

Contributions are welcome through focused pull requests.

1. Create a branch from `main`.
2. Make the smallest change that solves the problem.
3. Add or update tests for behavioral changes.
4. Run `python -m unittest discover -s tests -v`.
5. Update the README when CLI behavior, configuration, or the event schema changes.

Detection changes should describe expected true positives, likely false positives, MITRE ATT&CK
mapping, and validation data. Never commit real authentication logs or secrets.
