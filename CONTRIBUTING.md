# Contributing to ARAH

Thanks for looking. ARAH is small on purpose — bug reports, check/wordlist data, and
documentation fixes are the most useful contributions.

## Ground rules

- **Authorized testing only.** No features that add exploitation, bypass/evasion, DoS,
  mass scanning, or credential attacks. ARAH stays detect + repro.
- **Keep the guardrails**: single-host scope lock, GET + one OPTIONS, global rate limit,
  probe caps, no off-host redirects. PRs that remove them will be declined.
- **Small PRs**: one change per PR, with a test where it matters (`go test ./...`,
  `go vet ./...`, and `-race` for concurrency-touching changes).
- Update `STATE.md` (the file/symbol map) when you add or move functions, and README
  flags when you add options.

## Forks and redistributed builds

ARAH is MIT-licensed — forking is welcome. The license requires that you keep the
copyright notice in `LICENSE` and the SPDX headers in the source files.

If you redistribute a modified build, please also:

1. keep the author + canonical repository in the banner/report (`by nullchalant ·
   github.com/nullchalant/arah`), and
2. link back to https://github.com/nullchalant/arah so users can find the original.

The ARAH name and logo are not licensed for use as the branding of a derived product;
give your fork its own name and credit ARAH as the origin.
