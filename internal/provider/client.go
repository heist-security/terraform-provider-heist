package provider

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/heist-security/heist-go/heist"
)

// errMissingBody reports a 2xx response the SDK could not decode into its
// success type, for example one with a non-JSON content type.
var errMissingBody = errors.New("heist: response did not include the expected JSON body")

// clientFrom returns the SDK client passed from provider Configure. It returns
// nil without diagnostics before the provider is configured, which Terraform
// does when validating configuration.
func clientFrom(providerData any, diags *diag.Diagnostics) *heist.ClientWithResponses {
	if providerData == nil {
		return nil
	}
	client, ok := providerData.(*heist.ClientWithResponses)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("Expected *heist.ClientWithResponses, got %T.", providerData))
		return nil
	}
	return client
}

// parseID parses a Heist object ID, adding a diagnostic when it is not a UUID.
func parseID(id string, diags *diag.Diagnostics) (uuid.UUID, bool) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		diags.AddError("Invalid Heist ID", fmt.Sprintf("%q is not a UUID: %s", id, err))
		return uuid.UUID{}, false
	}
	return parsed, true
}

// allApplications yields every application matching params once, in the
// largest pages the API returns.
func allApplications(ctx context.Context, client *heist.ClientWithResponses, params heist.ListApplicationsParams) iter.Seq2[heist.Application, error] {
	size := 100
	params.Size = &size
	return uniqueByID(client.AllApplications(ctx, params), func(app heist.Application) string { return app.Id })
}

// uniqueByID yields each item of a paged list once. Lists are paged by
// offset, so an item added while paging can repeat the last one of a page.
func uniqueByID[T any](items iter.Seq2[T, error], id func(T) string) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		seen := map[string]bool{}
		for item, err := range items {
			if err == nil && seen[id(item)] {
				continue
			}
			seen[id(item)] = true
			if !yield(item, err) {
				return
			}
		}
	}
}
