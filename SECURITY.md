# Security Policy

## Reporting a vulnerability or evidence problem

If you find a security issue in the auditor, or sensitive data in a
released dataset, please report it privately to the owner through the
repository's private reporting channel (for example, the hosting
platform's private vulnerability reporting, if enabled) rather than
opening a public issue with the details.

Please include:

- What you found and where (file, release, and line or record if
  applicable).
- How to reproduce it, ideally with the auditor command and output.
- The impact you believe it has.

Do not include live credentials or other people's private data in a
report. If a released file contains a secret, say where it is without
repeating the secret itself.

## What to expect

- The owner acknowledges reports and investigates.
- Auditor defects are fixed with a regression test; methodology or
  definition changes are documented in `METHODOLOGY.md` and
  `CHANGELOG.md`.
- Evidence corrections are published as a new release. If a released
  file must be removed for safety or legal reasons, the removal and
  its reason are recorded in `CHANGELOG.md`; hashes are never
  silently rewritten.
- Credit is given to reporters who want it, once a fix or corrected
  release is published.

## Scope

In scope: the auditor code in `auditor/`, the schemas, the released
datasets, and the hash manifest. The auditor is standard-library-only
Python, reads local files, and makes no network requests; reports
about it should be reproducible offline.

Out of scope: systems, accounts, or data that are not part of this
repository. This repository contains no credentials by design, and
none should ever be added to a dataset or commit.

## Dataset hygiene

Before publishing a release, the owner checks that datasets contain
no secrets, credentials, private personal data, or material the owner
has no right to publish. Synthetic test fixtures are labelled
`SYNTHETIC` and contain no real records.
