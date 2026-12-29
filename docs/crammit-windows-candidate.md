# Crammit Windows production-protocol SDK candidate

This branch derives from the verified Mac production SDK at b62d0a095b3fba0ef7422fb9fff79b333a3272f4.
It adds the distinct Windows product identity, `crammit-win`, while retaining
the production key, endpoint, receipt format, three-slot protocol and the
Mac-only `crammit-mac` identity. It is not a retail release.

Run the Win32 production test job to compile the shipping pin and the isolated
offline fixtures. The fixture signing key is generated at runtime and cannot
authorize the real production client. Tests use no live licence requests.

Do not issue or activate real Windows licences until the server owner-only
Windows pilot has been implemented, tested and explicitly enabled. No changes
to the existing Mac application or deployed service are implied by this branch.
