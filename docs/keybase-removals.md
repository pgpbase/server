# Features Keybase has removed since 2016

A record of user-facing Keybase features that were removed, disabled or shut down, oldest first. Each row cites a primary source: a Keybase blog post, the Keybase Book, or the commit in [keybase/client](https://github.com/keybase/client) that removed the feature. "No announcement found" means we searched Keybase's blog, book and GitHub for a notice and found none; the removal was visible only in the client code or the app itself.

The last column says whether this server brings the feature back.

| When | Feature | What happened | Source | Announced | This server |
|---|---|---|---|---|---|
| 2017-03 | Coinbase identity proofs | Removed from about 11,000 profiles after Coinbase ended public payment pages. | [blog](https://keybase.io/blog/abrupt-termination-of-coinbase-support), `e6ea563702` "remove support for coinbase (#6275)" | Yes | No (the external service is gone) |
| 2018-11 | `keybase search` CLI | Deleted: "these results weren't verified … best just to disable this feature from the CLI". | `83296111da` (#14544) | Commit message only | No |
| 2018-11 | New Facebook proofs | Creating new Facebook proofs disabled; existing proofs are still checked. Reason not stated. | `c2f617e6af` (#14771), `0b238440b2` (#14777) | No announcement found | No |
| 2018-12 | Proof creation becomes server-controlled | The server can now stop new proofs for any service without a client release, so later proof changes leave no trace in the client. | `212a6093a5` (#14889) | Commit message only | This server sets its own proof config |
| 2019-10 | Stellar inflation destination | Setting and display removed. | `af5063a9c8` (#20597) | No announcement found | No |
| 2019-12 | Lumens airdrop / Space Drop | Ended early because of fake-account abuse: roughly 300M of the 2B XLM announced in September 2019 was distributed. | `bfe6c8be8f` "Drop airdrop. (#21770)"; [The Register](https://www.theregister.com/2019/12/12/keybase_ends_drops/) (press) | Yes (the announcement page is now offline) | No |
| 2020-01 | Merkle root in the Bitcoin blockchain | Replaced by anchoring in Stellar from 20 January 2020. | [Book: Bitcoin](https://book.keybase.io/docs/server/merkle-root-in-bitcoin-blockchain), [Book: Stellar](https://book.keybase.io/docs/server/stellar) | Book only | No (this server signs its own merkle roots; it doesn't anchor them anywhere) |
| 2020-04 | Directory listings on Keybase Sites | Off by default. | `4af90c3cab` (#23690) | No announcement found | Yes ([kbfs-public](https://github.com/pgpbase/kbfs-public)) |
| 2020-05 | Zoom acquisition | "There are no specific plans for the Keybase app yet." Development slows, though client commits continue through 2026. | [blog](https://keybase.io/blog/keybase-joins-zoom) | Yes | — |
| 2021-11 | Mastodon's Keybase proofs | Mastodon removed its integration (3.5.0), saying Keybase "has, to my knowledge, stopped development of its platform." | [mastodon#17045](https://github.com/mastodon/mastodon/pull/17045) | By Mastodon | — |
| 2022-12 | 32-bit Linux builds | i386 builds and packages dropped. | `310e8bc534` (#25312), `c9b15f203b` (#25313) | No announcement found | — |
| 2023-01 | Proof Integration Guide | Docs for adding new proof services deleted. Keybase had already "paused adding new instances" in 2019. | [book-content#114](https://github.com/keybase/book-content/pull/114) | No announcement found | Proof services are configured by the operator |
| 2023-03 | `username.keybase.pub` sites | Discontinued: "the usage of this product never took off". | [Book: Sites](https://book.keybase.io/sites) | Notice on keybase.pub | Yes ([kbfs-public](https://github.com/pgpbase/kbfs-public)) |
| 2023-07 | Stellar wallet | The app now says "Stellar Wallets are no longer supported in Keybase" and offers only key export. Most `keybase wallet` commands disabled. | `cca2cea4f2` "Wallets (#25796)" | No announcement found (users noticed in October 2023) | Partly: simulated ledger, see below |
| 2023-12 | Stellar wallet screens | Send, request, onboarding, transaction and trustline screens deleted inside a squash commit titled "v630 start". | `6a3aef2fca` (#25648) | No | — |
| 2024-02 | keybase.pub banner in public folders | "viewed by everyone at https://keybase.pub/…" removed from the Files tab. | `e20dfbe314` (#26257) | No | — |
| 2026-06 | Settings → Invitations; "What's New" (Keybase FM) | Both deleted inside a squash commit titled "Version 670 - clean2", which doesn't mention them. | `1943197406` (#29122) | No | No |
| 2026-08 | Browser extension and `kbnm` | Chrome/Firefox extension for chatting with Reddit/Twitter users, and its native-messaging host, deleted. Last store update October 2018. | `e3770b5750` (#29542) | No | No |
| 2026-08 | Web of Trust (vouching) | Deleted. It was built in 2020 but stayed hidden behind a flag. | `ef69fd23d6` (#29528) | No (never launched publicly) | No |
| 2026-11 | Public folder writes | Disabled on the server; the client only improves the error message. | `1be7e8a034` (#29914) | No | Yes: public folders are writable |
| 2026-11 | Stellar code, in-chat payments | Remaining wallet code, including `+5xlm@user` chat payments, deleted (about 45k lines). | `87059b9d98` "stellar cleanup (#29917)" | No | Endpoints still answered for clients older than v6.2.2 |
| 2026-12 | Public KBFS folders | "Public folders shut down in December 2026. Copy anything you need to keep." Docs changed in a PR titled "book copy edits", with no description. | [Book: Files](https://book.keybase.io/files), [book-content#150](https://github.com/keybase/book-content/pull/150) | Book only | Yes: public folders work |

## Degraded, not removed

- **Twitter proofs** broke around the x.com rename and were fixed in May 2026 (`#29256` "allow x.com").
- **Reddit proofs** started failing with 403s in 2024; the checker was moved to old.reddit.com (`#27060`), then to HTML pages (`#29279`, `#29325`).

## Not removed

These were checked and still exist in the current client: Keybase Git, exploding messages, bots, the People tab, cryptocurrency address proofs, FUSE/Dokan drivers, and account reset.

## About this server's Stellar support

This server keeps a simulated ledger, built from signed transactions the client submits. It never connects to the Stellar network, and nothing in it has value. Clients from v6.2.2 on show the wallet as unsupported, and current master has deleted it, so only clients older than v6.2.2 can use it in full.

Sources were checked in December 2026 against keybase/client master `59b24b9c83`. Corrections are welcome as issues or pull requests.
