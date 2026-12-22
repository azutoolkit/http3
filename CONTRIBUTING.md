# Contributing

Bug reports and pull requests are welcome. For anything larger than a fix, open an issue first, so that we agree on the
approach before you spend time on it. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Set up

Crystal 1.22.1 or newer, and OpenSSL **3.5 or newer** with its headers. Most systems still have an older one. If yours is
installed elsewhere, point the build and the programs at it:

```bash
export PKG_CONFIG_PATH=/opt/openssl/lib/pkgconfig LD_LIBRARY_PATH=/opt/openssl/lib
```

With an older OpenSSL the specs that need QUIC's handshake are left out. `REQUIRE_QUIC=1` fails instead, as CI does.

```bash
shards install
REQUIRE_QUIC=1 crystal spec
crystal tool format --check src spec samples
script/conformance.sh                      # h3spec, with and without Retry; H3SPEC names its binary
```

## What a change needs

- **A spec that fails without it.** For a rule of the protocol, name the RFC section. For a limit or a defence, the spec
  must fail when the check is removed.
- **The conformance suite stays green:** [h3spec](https://github.com/kazu-yamamoto/h3spec).
- **Formatted code**, and documentation in `README.md` when behaviour or an option changes.
- One subject per pull request, with a message that says why.

## Where code may come from

This is an independent implementation. Write from the specifications: RFC 9000, 9001 and 9002 (QUIC), RFC 9114 (HTTP/3), RFC 9204 (QPACK) and RFC 9110 (HTTP semantics).
Do not copy or translate code or tests from other implementations, whatever their license. By contributing you state that the
work is yours to give and agree to license it under the [MIT license](LICENSE).

## Review

`master` is protected: changes arrive by pull request, with one approval and green CI. A first-time contributor's CI run may
wait until a maintainer starts it.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
