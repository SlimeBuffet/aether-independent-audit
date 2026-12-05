# Sanitization report (from recorded test evidence)

- Package: 16 text files, MIT licence, Python standard library only, no real
  graph/queue/data, no bytecode caches.
- Builtin scanner with privately defined deny terms: **14 files scanned,
  0 findings**.
- Manual grep found only the scanner's own regex patterns and deliberately
  split test fragments - no credentials, private paths, or real data.
- Scanner hardening recorded after independent review: excludes
  `.venv/demo/dist/build/*.egg-info`, covers `.env/.pem/.key` and Windows
  paths, never echoes deny terms; a sanitize run over 0 files and presence
  of sensitive files were caught and fixed in a second verifier round.
- Unit tests: 15/15 passing, including a private-marker absence test and
  clean/dirty sanitization cases; clean-copy install verified.

## Honest limitations

- The deny-term list is private; the exact scan is not reproducible from
  public data alone.
- 14 of 16 manifest files scanned; the 2 unscanned files are not named in
  the evidence.
- Independent verifier execution was blocked twice; runtime evidence is
  from the coordinator, with independent static checks.
- Scope is the public package only, not the private workspace.
