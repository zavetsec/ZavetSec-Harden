# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in **ZavetSec-Harden**.

Report it privately through GitHub: **Security → Report a vulnerability** in this repository. If that button is not available, write to **info@zavetsec.net** with `SECURITY: ZavetSec-Harden` in the subject.

Please include:

- the version or commit you tested
- steps or an input file that reproduce the problem
- what an attacker gains

## What counts

This tool runs with elevated rights on hosts that may already be compromised, and its report is opened on an analyst workstation. Of particular interest:

- crafted input (log, file, message, registry or network data) that executes code or alters the report, for example script injection into the HTML report
- anything that sends data from the host or from the report to a third party without the operator asking for it
- changes to the system that the tool did not announce, or that its rollback does not undo

## Supported versions

Only the latest release receives fixes.
