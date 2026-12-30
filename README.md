# security.txt check for Checkmk

An active check for the [security.txt](https://www.rfc-editor.org/rfc/rfc9116) file of a web site. A `security.txt` tells researchers where to report a security problem, and it has a mandatory expiry date that is easy to forget. This check warns you before that date.

![Tests](https://github.com/ello-lithuania/checkmk-security-txt/actions/workflows/test.yml/badge.svg)

## What it checks

The check reads `https://<host>/.well-known/security.txt`.

| State | Reason |
| --- | --- |
| CRIT | The file cannot be read, is not UTF-8, is larger than 128 KiB, has expired, or lacks `Contact` or `Expires` |
| WARN / CRIT | The file expires soon (default: 30 and 7 days) |
| WARN | Wrong content type, an address without https, a repeated field, a broken line, or a `Canonical` field that does not list the checked address |
| your choice | There is no file (404 or 410; default: CRIT) |

The remaining time is stored as the metric `security_txt_remaining`.

A redirect is followed only to an https address and is shown in the output. An OpenPGP cleartext signature is skipped, not verified.

## Install

You need Checkmk 2.4 or 2.5. There is no agent part and there are no extra Python modules.

```
mkp add security_txt-1.0.0.mkp
mkp enable security_txt 1.0.0
```

Then add a rule under **Setup > Services > HTTP, TCP, Email, ... > Networking > Check security.txt of a web site**.

To try the check without Checkmk:

```
python3 plugins/security_txt/libexec/check_security_txt --host securitytxt.org --expires 2592000 604800
```

## Tests

`python3 -m unittest discover -s tests` runs the unit tests. The workflow also builds the package, installs it in Checkmk 2.4 and 2.5, creates rules through the REST API and runs the check against real sites.

## About

Made by [kokybiskasvetaine.lt](https://kokybiskasvetaine.lt/en/), a web developer from Lithuania, with the help of AI (Claude). License: GPL v2, see [COPYING](COPYING).

Checkmk is a trademark of Checkmk GmbH. This project is not affiliated with Checkmk GmbH.
