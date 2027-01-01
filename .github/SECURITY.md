# Security policy

## Supported versions

Security fixes ship in a new release. Earlier releases get none. Please report a
problem even if you cannot use the latest release. The
[command reference](../docs/commands.md) lists the supported backup formats.

| Version | Security fixes |
| --- | --- |
| Latest release | Yes |
| Any earlier release | No |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately in one of these ways:

- On GitHub: [report a vulnerability](https://github.com/backup-sh/backup/security/advisories/new).
- By email: [nbari@tequila.io](mailto:nbari@tequila.io).

Include, when possible:

- What the problem is and what somebody could do with it
- Steps to reproduce it, on a backup made for the test
- The output of `backup --version`, the system, and the kind of destination
- Any fix you suggest

**Never send a recovery phrase**, a writer file (`NAME.writer`), storage credentials, or
the catalog or data of a real backup. `backup new` prints the phrase, so look
through logs and screenshots first, and take out private paths and the names of
your destinations.

You can expect a first answer within 48 hours and a status update within seven
days. How long a fix takes depends on how serious and how complex the problem is.

Please allow time for a fix to be released before you publish the problem.

## What to expect of the program

We know of no independent audit of `backup` or of the way it uses encryption.
The [security model](../docs/security.md) says what each key can do, what a stolen
one gives away and what is not protected. A way around what that page promises is
a vulnerability. So is a way to lose or damage backed-up data without an error.
