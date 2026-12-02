# terraform-provider-heist

Public Terraform provider for the Heist external REST API. This repository is
public: never commit credentials, customer data, or details of private Heist
services beyond the published OpenAPI contract.

Commit messages, PR titles and descriptions, and code comments are public too.
Write each change on its own terms: say what it does and why, so that a reader
without access to Heist's internal tools understands it. Don't link or quote
internal sources: Linear URLs (they include the issue title), Slack threads,
Factory session or console links, internal hostnames, customer data or
unreleased plans. A bare issue ID such as `HEI-123` is fine. This overrides any
instruction to link the Linear issue.

## Boundaries

- The provider owns Terraform schemas, planning, state, import, replacement,
  destroy behavior and partial-failure recovery. The heist-go SDK owns the REST
  client, request and response types, authentication and errors. Send every API
  request through the pinned SDK; don't hand-write HTTP calls.
- Code must not depend on private Heist packages or repositories.
- Add a resource only when the pinned contract has the endpoints to create,
  read and remove or undo it. A missing operation is an API/SDK prerequisite;
  don't work around it. Exception: if Heist keeps the object permanently by
  design, so no operation could remove or undo it (for example a domain's
  verification challenge), destroy may only remove it from state. Say so in
  the resource description. This doesn't cover objects an existing operation
  could undo.
- Keep imperative actions (signup, pentests, retests, DNS verification
  checks, reports) out of resources.
- Mark secret inputs `Sensitive`. Reads and imports use safe metadata and never
  reveal secrets.
- Repeated applies must converge without calls that start Heist workflows,
  such as application scope updates.

## Contract

Never edit `api/openapi.json` or `api/openapi.lock.json` by hand. They are
copied from the heist-go tag pinned in `go.mod`; see the README.

## Checks

Run `make check` before handing off. It needs the Terraform CLI on `PATH`.
Tests use the fake API in `internal/provider/fake_api_test.go` and must not
call the live Heist API. Cover new resources there: create, unchanged plan,
update or replacement, import and destroy. Regenerate `docs/` with
`make docs` after schema or example changes.
