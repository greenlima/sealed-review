# Security

## Reporting a vulnerability

Report it privately through GitHub:
[report a vulnerability](https://github.com/greenlima/sealed-review/security/advisories/new) (the
repository's Security tab). Please do not open a public issue. Say what is affected, the release or commit,
and how to reproduce it.

Countersign has a single maintainer. You get a first answer within 7 days and an assessment within 30 days.

## Scope

In scope:

- The watcher: a check that passes when the evidence does not support it, a verdict drafted from evidence
  it did not verify, or `ask` showing an answer the reviewed model did not sign.
- The gate: a request let through to a machine the feed does not review, under an expired verdict, or to a
  host the feed has ended.
- The mirror contract on NEAR testnet: an entry it accepts that the watcher refuses, or the reverse.
- The feed's signatures and chain: an entry accepted though not signed by a current feed key, or out of
  chain.
- The published method ([METHOD.md](METHOD.md)): a check that cannot show what it claims, or a way for a
  provider to pass a check without meeting it.

Out of scope: the systems of a provider Countersign reviews, NEAR AI's or another's (their models,
gateways, machines and key services).
Report those to the provider through its own published channel. If a provider's flaw makes Countersign's
checks pass when they should not, that part is in scope here.

## A suspected feed-key compromise

If you believe a feed key (`feed-public-a.pem` or `feed-public-b.pem`) is compromised, or the feed holds an
entry its maintainer did not sign, report it at once and say so in the title. The other key can sign an
entry that retires a compromised key; entries signed by a retired key are refused from then on (README,
step 3).

## Supported versions

Only the latest release receives fixes. Older releases keep verifying the feed, but a flaw found in them is
fixed only in a new release.

## Disclosure

Disclosure is coordinated: we agree a publication date with you, by default within 90 days of your report,
sooner once a fix is released. The fix's release notes ([CHANGELOG.md](CHANGELOG.md)) describe the flaw and
credit you if you wish. There is no bug bounty.

## Flaws in a provider that Countersign finds

This file covers flaws in Countersign itself. Flaws Countersign finds in a provider it reviews follow
[Independence](METHOD.md#independence) in METHOD.md: the provider is told privately before a verdict that
shows a warning or a failure is published.
