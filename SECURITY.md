# Security policy

## Reporting a vulnerability

Please do not open a public issue. Report it through
[GitHub's private vulnerability reporting](https://github.com/azutoolkit/http3/security/advisories/new), or by email to the
maintainer listed in `shard.yml`.

Say which version or commit you used, how to reproduce it (the frames or requests sent, a spec, a capture) and what an
attacker gains.

This shard is experimental and has not served production traffic yet. Reports are welcome all the same.

What to expect:

- an acknowledgement within 5 working days;
- a fix on `master` as soon as one is ready, with a GitHub security advisory;
- credit in the advisory, unless you prefer otherwise;
- coordinated disclosure within 90 days of the report, sooner once a fix is released.

## Supported versions

Fixes land on `master` and ship in the next release. Earlier releases are not patched.

## Scope

In scope: flaws in packet protection or the handshake, address validation and amplification, request smuggling, reading another
request's data, memory or CPU a client can use up despite the limits in `HTTP3::Config`, and crashes caused by what a
client sends.

Out of scope: vulnerabilities in OpenSSL or Crystal itself, and limits the application raised or turned off.
