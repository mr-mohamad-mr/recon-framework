# Security policy

## Reporting a vulnerability in recon-framework

Please report vulnerabilities in this project privately through
[GitHub private vulnerability reporting](https://github.com/mr-mohamad-mr/recon-framework/security/advisories/new)
rather than a public issue. Include the version (`recon --version`), the command you ran and what
happened. You will get a reply as soon as possible, and a fix will be credited in the changelog
unless you prefer otherwise.

Examples of what counts: command or option injection through targets or config, files written
outside the output directory, script injection in reports, secrets stored unredacted.

## Using this tool responsibly

recon-framework is for systems you own or are explicitly authorised to test. Reports about the tool
being used against systems without permission are out of scope here; contact the affected
organisation or the relevant authorities instead.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | ✅ |
| 1.x | ❌ (shell-based, has the issues listed under 2.0.0 "Fixed") |
