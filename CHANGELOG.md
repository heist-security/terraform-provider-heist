# Changelog

## [0.5.0](https://github.com/heist-security/terraform-provider-heist/compare/v0.4.1...v0.5.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* **deps:** heist_credential no longer accepts type = "ANON" or the anon block, because the Heist API removed ANON credentials. Remove such resources from configuration and state.

### Features

* **deps:** update heist-go to v0.16.1 and remove ANON credentials ([#31](https://github.com/heist-security/terraform-provider-heist/issues/31)) ([4b8b616](https://github.com/heist-security/terraform-provider-heist/commit/4b8b61615c440783950385499f1df74657f53ae4))
