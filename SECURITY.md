# Security policy

## Supported versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Use GitHub's private
vulnerability-reporting feature if it is enabled for the repository. Otherwise, contact the
repository owner privately and include:

- the affected version or commit;
- reproduction steps using non-sensitive sample data;
- the expected and observed behavior; and
- any suggested remediation.

Do not include real credentials, private authentication logs, tokens, or personally identifiable
information.

## Data handling

Auth Threat Detector runs locally and makes no network requests. Reports repeat usernames, source
IPs, timestamps, and event identifiers from their input. Store generated reports according to your
organization's log-retention and access-control requirements.
