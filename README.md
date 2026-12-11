# terraform-provider-heist

The Terraform provider for [Heist](https://heist.security). It manages
workspace configuration through the Heist external REST API, using the public
Go SDK in [heist-go](https://github.com/heist-security/heist-go).

| Type | Name | Purpose |
| --- | --- | --- |
| Resource | `heist_application` | An application and whether it is in testing scope |
| Resource | `heist_scope_rule` | A URL `ALLOW`/`BLOCK` scope rule |
| Resource | `heist_credential` | A test account Heist signs in with |
| Resource | `heist_application_credentials` | The credentials an application uses, by tenant and privilege |
| Resource | `heist_application_documentation` | API documentation Heist uses to test an application, by URL or uploaded file |
| Resource | `heist_application_git_repository` | The git repository holding an application's code |
| Resource | `heist_code_review_repository` | A repository enrolled in code review and the files its reviews cover |
| Data source | `heist_application` | Looks up one application by ID or URL |
| Data source | `heist_applications` | Lists applications matching filters |
| Data source | `heist_credential` | A credential's safe metadata and application links |
| Data source | `heist_credentials` | Every credential's safe metadata and application links |

Reference documentation for each is in [`docs/`](docs/). Credential secrets
are write-only attributes, which need Terraform 1.11 or later.

## Using the provider

Create an OAuth app in **Settings → OAuth apps** in Heist and export its client
ID and secret:

```sh
export HEIST_CLIENT_ID=...
export HEIST_CLIENT_SECRET=...
```

The provider exchanges them for access tokens and refreshes tokens before they
expire, so long applies don't outlive a token. To use an access token you
already have, export `HEIST_ACCESS_TOKEN` instead. Each environment variable
can also be set as a provider attribute; see [`docs/index.md`](docs/index.md).
Credentials in the provider configuration take precedence: setting
`access_token` there ignores `HEIST_CLIENT_ID` and `HEIST_CLIENT_SECRET`, and
setting `client_id` or `client_secret` ignores `HEIST_ACCESS_TOKEN`. Exporting
both kinds of credential with neither in the configuration is an error.

```terraform
terraform {
  required_providers {
    heist = {
      source = "heist-security/heist"
    }
  }
}

provider "heist" {}

resource "heist_application" "app" {
  url = "https://app.example.com"
}

resource "heist_scope_rule" "block_admin" {
  pattern = "app.example.com/admin/**"
  action  = "BLOCK"
}
```

Heist retains application history, so destroying a `heist_application`
excludes the application from scope instead of deleting it.

Imperative actions, such as signing up, pentests, retests, DNS verification
checks and report generation, are not Terraform resources. Use the `heist` CLI
from heist-go for those.

## Development

Requires Go (version in `go.mod`), `make`, and the Terraform CLI on `PATH`
(the version CI installs is in `.github/workflows/ci.yml`). No Heist
credentials, private repositories, or network access to Heist are needed.

```sh
make deps    # download modules; the only step that needs the network
make check   # everything CI runs: gofmt, vet, build, tests, docs
make docs    # regenerate docs/ from the schema and examples/
```

After `make deps`, every check works offline, for example with `GOPROXY=off`.
CI runs the checks this way.

Tests run the real Terraform CLI against an in-memory fake of the Heist API in
`internal/provider/fake_api_test.go`. They cover create, read, unchanged plans,
update, import and destroy, and count the API calls that start Heist workflows.

To try a local build in Terraform, add a
[development override](https://developer.hashicorp.com/terraform/cli/config/config-file#development-overrides-for-provider-developers)
for `heist-security/heist` that points at the `dist/` directory `make build`
writes to.

### API contract and SDK

The provider pins a released `github.com/heist-security/heist-go` version in
`go.mod` and sends every API request through its client. `api/openapi.json` is
a byte-for-byte copy of the published contract that SDK release was generated
from. `api/openapi.lock.json` records its source URL and SHA-256. A test checks
the SHA-256 against the file and the file's `info.version` against the SDK's
`heist.APIVersion`. Heist publishes the contract at
`https://openapi.heist.security/latest.json` without major versions; it
deprecates operations and fields with a sunset date before removing them.

A scheduled workflow adopts each new SDK release: `scripts/bump-sdk.sh`
updates `go.mod` to the newest published heist-go release and copies its
`api/openapi.json` and `api/openapi.lock.json` with `scripts/sync-contract.sh`.
The workflow opens a PR with the result, which merges when checks pass.
Renovate leaves heist-go alone, because it can't copy the contract.

To adopt a release by hand, run the same script (it needs `gh` logged in), or
pick a version yourself:

```sh
go get github.com/heist-security/heist-go@v0.10.0
go mod tidy
scripts/sync-contract.sh
```

### Releases

[release-please](https://github.com/googleapis/release-please) keeps a release
PR open on `main` with the next version and changelog, taken from the
Conventional Commit titles of merged PRs (`feat:` bumps the minor version and
`fix:` the patch version while releases are `v0.x`). Merging that PR releases:
the **Release** workflow creates the `vX.Y.Z` tag and a draft release, builds
the assets with `scripts/build-release.sh`, signs the checksums in the
`release` environment, records build provenance, uploads the assets and
publishes the release. The Terraform Registry then picks up the new version.

Don't push release tags by hand. Published tags and releases are immutable;
fix mistakes with a new version. If the workflow fails after creating the
draft, use **Re-run failed jobs**: a full re-run finds no new release and skips
the build.
