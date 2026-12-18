# Security policy

`@zanoo/mcp-signin` decides who gets access to other people's data. Please treat bugs in it accordingly.

## Reporting a vulnerability

**Please don't open a public issue.** Use either of these:

- GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting).
- Email: **security@zanoo.in**. Encrypt to our key if you like; it is linked from https://zanoo.in/.well-known/security.txt.

Please include:

- the version
- a short description of the problem
- steps or a test that shows it
- what an attacker gains

## What happens next

| Step                                                                    | When                                                         |
| ----------------------------------------------------------------------- | ------------------------------------------------------------ |
| We confirm we got your report                                           | within 2 working days                                        |
| We say whether we agree it's a vulnerability, and its severity          | within 7 days                                                |
| A fix is released for critical and high issues                          | within 7 days of confirming (sooner if it's being exploited) |
| A GitHub Security Advisory, with a CVE where it qualifies, is published | when the fix ships                                           |

We credit reporters in the advisory unless you'd rather not be named. Please give us until the fix ships before you publish details.

## Supported versions

| Version                          | Security fixes  |
| -------------------------------- | --------------- |
| Latest minor of the latest major | ✓               |
| Older                            | Upgrade, please |

Before 1.0, only the newest 0.x release gets fixes.

## Scope

**In scope:**

- everything under `packages/`
- the threat model in THREATS.md: a rule that doesn't hold is a vulnerability

**Not in scope** (but tell us anyway if you spot something):

- the example apps, which are teaching code
- vulnerabilities in your own login or consent page

## How we keep releases safe

- **Releases** are published only from GitHub Actions, with npm provenance (trusted publishing). No personal tokens are used.
- **npm accounts** that can publish must use two-factor authentication.
- **Security-relevant changes** need review by both maintainers. Every rule in THREATS.md has a test that CI enforces.
