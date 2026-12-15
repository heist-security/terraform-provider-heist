package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/heist-security/heist-go/heist"
)

// TestContractSnapshot checks that the committed OpenAPI snapshot matches its
// lock file and the contract the pinned SDK release was generated from. The
// lock's source URL is not checked: Heist now publishes only latest.json, and
// older SDK releases record major or MAJOR.MINOR.PATCH URLs.
func TestContractSnapshot(t *testing.T) {
	var lock struct {
		SHA256 string `json:"sha256"`
	}
	data, err := os.ReadFile("../../api/openapi.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile("../../api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(snapshot)
	if got := hex.EncodeToString(sum[:]); got != lock.SHA256 {
		t.Errorf("api/openapi.json SHA-256 is %s, lock file says %s", got, lock.SHA256)
	}
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(snapshot, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != heist.APIVersion {
		t.Errorf("snapshot info.version %s does not match the pinned SDK's heist.APIVersion %s; update the snapshot with the SDK", doc.Info.Version, heist.APIVersion)
	}
}
