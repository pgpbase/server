# Contributing

Thanks for helping. pgpbase is a foundation project: changes that make the server more complete, more correct against the real clients, or easier to run and fork are the best fit.

## Before you open a pull request

- `go vet ./...` and `go test ./...` pass, and code is `gofmt`ed.
- For anything a real client exercises, run `make test-integration` (it builds the client from `UPSTREAM_ROOT`, default `../client`, and drives an unmodified daemon through the servers). The client checkout must be at the commit in `cmd/integration-test/upstream_pin.txt` (`git -C ../client checkout $(cat cmd/integration-test/upstream_pin.txt)`), otherwise the preflight check refuses to run. Say in the pull request if you could not.
- New Go files start with the SPDX header used elsewhere:
  ```go
  // SPDX-License-Identifier: AGPL-3.0-or-later
  // Copyright 2026 dw5 and the pgpbase contributors
  ```
- No real account data in tests or fixtures: use the seeded users (alice, bob, carol) or synthetic identifiers.
- After changing dependencies, run `scripts/gen-notices.sh`.

## Sign-off (DCO)

Every commit must be signed off, certifying the [Developer Certificate of Origin](https://developercertificate.org/): that you wrote the change or otherwise have the right to submit it under this project's licence.

```sh
git commit -s
```

This adds a `Signed-off-by: Your Name <you@example.com>` line. There is no CLA.

## Licence

Contributions are licensed under the [GNU AGPL v3.0 or later](LICENSE), the same as the project.
