package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/heist-security/heist-go/heist"
)

const (
	testToken        = "test-token"
	testClientID     = "test-client-id"
	testClientSecret = "test-client-secret"
)

// fakeAPI is an in-memory Heist API covering the operations the provider
// uses. Tests seed and inspect its fields directly; lock mu while the
// provider may be running.
type fakeAPI struct {
	mu    sync.Mutex
	url   string
	apps  map[string]*heist.Application
	rules map[string]*heist.ScopeRule
	creds map[string]*fakeCredential
	// domains are seeded by tests; the API has no endpoint to create one.
	domains map[string]*fakeDomain
	// docs holds application documentation by ID.
	docs map[string]*heist.ApplicationDocumentation
	// uploads holds documentation files PUT to signed upload URLs, by file
	// ID. A nil value is an upload URL that hasn't received a file.
	uploads map[string][]byte
	// repos are the repositories visible through connected git providers,
	// seeded by tests with their default branch.
	repos []fakeRepository
	// gitAttachCalls counts repository links, which enroll the repository in
	// code review; gitDetachCalls counts unlinks.
	gitAttachCalls int
	gitDetachCalls int
	// reviewRepos holds repositories enrolled in code review, by ID. Linking a
	// repository to an application enrolls it too.
	reviewRepos map[string]*heist.CodeReviewRepository
	// reviewAdds, reviewScopeCalls and reviewRemoves count code review
	// enrollments, review scope updates and removals.
	reviewAdds       int
	reviewScopeCalls int
	reviewRemoves    int
	// documentationAdds counts added documentation, which starts a Heist
	// processing workflow.
	documentationAdds int
	// optionsCalls counts requests for a generated email or phone.
	optionsCalls int
	// passwordCalls and customCalls count in-place credential updates.
	passwordCalls int
	customCalls   int
	// scopeCalls counts scope updates, which start Heist workflows.
	scopeCalls int
	// linkCalls counts credential link, unlink and reorder requests.
	linkCalls int
	// challengeRequests counts requests to issue a verification challenge.
	challengeRequests int
	// autoIncludeCalls counts domain auto-include updates.
	autoIncludeCalls int
	// failScope makes scope updates return a server error.
	failScope bool
	// issued holds unused access tokens from the token endpoint. Each is
	// accepted once, standing in for a token that expires, so a provider that
	// does not refresh tokens fails on its second request.
	issued map[string]bool
	// exchanges counts client credentials exchanges at the token endpoint.
	exchanges int
	// discoverWhilePaging adds an application that sorts first before each
	// request for page 2 of the application list, standing in for Heist
	// discovering one while a client pages through the list.
	discoverWhilePaging bool
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	clearCredentialEnv(t)
	f := &fakeAPI{
		apps:    map[string]*heist.Application{},
		rules:   map[string]*heist.ScopeRule{},
		creds:   map[string]*fakeCredential{},
		domains: map[string]*fakeDomain{},
		docs:    map[string]*heist.ApplicationDocumentation{},
		uploads: map[string][]byte{},
		issued:  map[string]bool{},

		reviewRepos: map[string]*heist.CodeReviewRepository{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /applications", f.createApplication)
	mux.HandleFunc("GET /applications", f.listApplications)
	mux.HandleFunc("GET /applications/{id}", f.getApplication)
	mux.HandleFunc("POST /applications/{id}/scope", f.updateApplicationScope)
	mux.HandleFunc("POST /applications/{id}/credential-order", f.reorderCredentials)
	mux.HandleFunc("POST /applications/{id}/git-repository", f.attachGitRepository)
	mux.HandleFunc("DELETE /applications/{id}/git-repository", f.detachGitRepository)
	mux.HandleFunc("POST /applications/documentation-upload", f.createDocumentationUploadURL)
	mux.HandleFunc("POST /applications/{id}/documentation", f.addDocumentation)
	mux.HandleFunc("DELETE /applications/{id}/documentation/{documentationId}", f.deleteDocumentation)
	mux.HandleFunc("GET /code-review-repositories", f.listCodeReviewRepositories)
	mux.HandleFunc("POST /code-review-repositories", f.addCodeReviewRepositories)
	mux.HandleFunc("POST /code-review-repositories/{id}/review-scope", f.updateCodeReviewScope)
	mux.HandleFunc("DELETE /code-review-repositories/{id}", f.removeCodeReviewRepository)
	mux.HandleFunc("POST /scope/rules", f.createScopeRule)
	mux.HandleFunc("GET /scope/rules/{id}", f.getScopeRule)
	mux.HandleFunc("DELETE /scope/rules/{id}", f.deleteScopeRule)
	mux.HandleFunc("GET /credentials", f.listCredentials)
	mux.HandleFunc("POST /credentials", f.createCredential)
	mux.HandleFunc("GET /credentials/options", f.credentialOptions)
	mux.HandleFunc("GET /credentials/{id}", f.getCredential)
	mux.HandleFunc("DELETE /credentials/{id}", f.deleteCredential)
	mux.HandleFunc("POST /credentials/{id}/custom", f.updateCustomCredential)
	mux.HandleFunc("POST /credentials/{id}/password", f.setCredentialPassword)
	mux.HandleFunc("POST /credentials/{id}/link", f.linkCredential)
	mux.HandleFunc("POST /credentials/{id}/unlink", f.unlinkCredential)
	mux.HandleFunc("GET /domains", f.listDomains)
	mux.HandleFunc("GET /domains/{id}", f.getDomain)
	mux.HandleFunc("POST /domains/{id}/auto-include", f.updateDomainAutoInclude)
	mux.HandleFunc("GET /domains/{id}/verification-challenge", f.getVerificationChallenge)
	mux.HandleFunc("POST /domains/{id}/verification-challenge", f.requestVerificationChallenge)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/oauth2/token" {
			f.token(w, r)
			return
		}
		if fileID, ok := strings.CutPrefix(r.URL.Path, "/storage/"); ok && r.Method == http.MethodPut {
			f.storeUpload(w, r, fileID)
			return
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token != testToken && !f.issued[token] {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		delete(f.issued, token)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// providerConfig returns HCL configuring the provider against the fake.
func (f *fakeAPI) providerConfig() string {
	return fmt.Sprintf(`
provider "heist" {
  server_url   = %q
  access_token = %q
}
`, f.url, testToken)
}

// clientCredentialsConfig returns HCL configuring the provider against the
// fake with client credentials and the fake's token endpoint.
func (f *fakeAPI) clientCredentialsConfig() string {
	return fmt.Sprintf(`
provider "heist" {
  server_url    = %q
  token_url     = %q
  client_id     = %q
  client_secret = %q
}
`, f.url, f.url+"/oauth2/token", testClientID, testClientSecret)
}

// clearCredentialEnv stops credentials in the developer's environment from
// affecting provider configuration in tests.
func clearCredentialEnv(t *testing.T) {
	t.Helper()
	for _, env := range []string{"HEIST_ACCESS_TOKEN", "HEIST_CLIENT_ID", "HEIST_CLIENT_SECRET", "HEIST_TOKEN_URL", "HEIST_SERVER_URL"} {
		t.Setenv(env, "")
	}
}

func testProviderFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"heist": providerserver.NewProtocol6WithError(New("test")()),
	}
}

func (f *fakeAPI) createApplication(w http.ResponseWriter, r *http.Request) {
	var body heist.CreateApplicationJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Like the API, normalize a bare origin to include a trailing slash.
	appURL := body.Url
	if strings.Count(appURL, "/") == 2 {
		appURL += "/"
	}
	app := &heist.Application{
		Id:                   uuid.NewString(),
		Url:                  appURL,
		InScope:              true,
		MainTarget:           true,
		CreatedAt:            "2026-11-23T00:00:00Z",
		ParentApplicationIds: []string{},
	}
	f.apps[app.Id] = app
	writeJSON(w, http.StatusCreated, map[string]any{"application": app, "documentation": nil, "documentationWorkflowId": nil})
}

func (f *fakeAPI) getApplication(w http.ResponseWriter, r *http.Request) {
	app, ok := f.apps[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, f.applicationDetail(app))
}

// applicationDetail returns the application with its documentation. The
// other fields ApplicationDetail adds to Application are left out.
func (f *fakeAPI) applicationDetail(app *heist.Application) any {
	docs := []heist.ApplicationDocumentation{}
	for _, doc := range f.docs {
		if doc.ApplicationId == app.Id {
			docs = append(docs, *doc)
		}
	}
	return struct {
		*heist.Application
		Documentation []heist.ApplicationDocumentation `json:"documentation"`
	}{app, docs}
}

type fakeRepository struct {
	provider, owner, project, name, defaultBranch string
}

// attachGitRepository links a connected repository, matched exactly like
// the API, and stores its default branch unless the request names one.
func (f *fakeAPI) attachGitRepository(w http.ResponseWriter, r *http.Request) {
	app, ok := f.apps[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.AttachApplicationGitRepositoryJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || (body.DefaultBranch != nil && *body.DefaultBranch == "") {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	repo, ok := f.connectedRepository(string(body.Provider), body.Owner, ptrValue(body.Project), body.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "repository_not_found")
		return
	}
	branch := repo.defaultBranch
	if body.DefaultBranch != nil {
		branch = *body.DefaultBranch
	}
	f.gitAttachCalls++
	enrolled := f.enroll(repo, branch)
	f.setGitRepository(app, map[string]any{
		"id": "repo-" + repo.name, "provider": repo.provider, "owner": repo.owner, "project": enrolled.Project,
		"name": repo.name, "defaultBranch": branch, "createdAt": "2026-12-01T00:00:00Z",
		"updatedAt": "2026-12-01T00:00:00Z", "lastAnalyzedAt": nil,
	}, body.SubPath)
	writeJSON(w, http.StatusOK, f.applicationDetail(app))
}

func (f *fakeAPI) detachGitRepository(w http.ResponseWriter, r *http.Request) {
	app, ok := f.apps[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	f.gitDetachCalls++
	f.setGitRepository(app, nil, nil)
	writeJSON(w, http.StatusOK, f.applicationDetail(app))
}

// connectedRepository finds a repository visible through a connected git
// provider, matched exactly like the API.
func (f *fakeAPI) connectedRepository(provider, owner, project, name string) (fakeRepository, bool) {
	i := slices.IndexFunc(f.repos, func(repo fakeRepository) bool {
		return repo.provider == provider && repo.owner == owner && repo.project == project && repo.name == name
	})
	if i < 0 {
		return fakeRepository{}, false
	}
	return f.repos[i], true
}

// enroll enrolls the repository in code review on the branch, or sets the
// branch of an existing enrollment and the applications linked to it, and
// returns the enrollment.
func (f *fakeAPI) enroll(repo fakeRepository, branch string) *heist.CodeReviewRepository {
	for _, enrolled := range f.reviewRepos {
		if string(enrolled.Provider) == repo.provider && enrolled.Owner == repo.owner &&
			ptrValue(enrolled.Project) == repo.project && enrolled.Name == repo.name {
			enrolled.DefaultBranch = branch
			for _, app := range f.linkedApplications(enrolled) {
				app.GitRepository.DefaultBranch = branch
			}
			return enrolled
		}
	}
	enrolled := &heist.CodeReviewRepository{
		Id:            uuid.NewString(),
		Provider:      heist.CodeReviewRepositoryProvider(repo.provider),
		Owner:         repo.owner,
		Name:          repo.name,
		DefaultBranch: branch,
	}
	if repo.project != "" {
		enrolled.Project = &repo.project
	}
	enrolled.ReviewScope.Include, enrolled.ReviewScope.Exclude = []string{}, []string{}
	f.reviewRepos[enrolled.Id] = enrolled
	return enrolled
}

func (f *fakeAPI) listCodeReviewRepositories(w http.ResponseWriter, r *http.Request) {
	provider := r.URL.Query().Get("provider")
	repos := []heist.CodeReviewRepository{}
	for _, id := range slices.Sorted(maps.Keys(f.reviewRepos)) {
		if repo := f.reviewRepos[id]; provider == "" || string(repo.Provider) == provider {
			repos = append(repos, *repo)
		}
	}
	writeJSON(w, http.StatusOK, repos)
}

// addCodeReviewRepositories enrolls connected repositories, saving none if
// any is unavailable.
func (f *fakeAPI) addCodeReviewRepositories(w http.ResponseWriter, r *http.Request) {
	var body heist.AddCodeReviewRepositoriesJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Repositories) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var repos []fakeRepository
	for _, req := range body.Repositories {
		repo, ok := f.connectedRepository(string(req.Provider), req.Owner, ptrValue(req.Project), req.Name)
		if !ok || (req.DefaultBranch != nil && *req.DefaultBranch == "") {
			writeError(w, http.StatusBadRequest, "repository_not_found")
			return
		}
		repos = append(repos, repo)
	}
	enrolled := []heist.CodeReviewRepository{}
	for i, repo := range repos {
		// Like linking, an omitted branch sets the repository's default
		// branch, even on an existing enrollment.
		branch := repo.defaultBranch
		if body.Repositories[i].DefaultBranch != nil {
			branch = *body.Repositories[i].DefaultBranch
		}
		f.reviewAdds++
		enrolled = append(enrolled, *f.enroll(repo, branch))
	}
	writeJSON(w, http.StatusOK, enrolled)
}

// updateCodeReviewScope replaces the review patterns, normalizing them like
// the API.
func (f *fakeAPI) updateCodeReviewScope(w http.ResponseWriter, r *http.Request) {
	repo, ok := f.reviewRepos[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.UpdateCodeReviewRepositoryScopeJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Include == nil || body.Exclude == nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	normalize := func(patterns []string) []string {
		out := []string{}
		for _, p := range patterns {
			p = strings.TrimPrefix(p, "./")
			if strings.TrimSpace(p) != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
		return out
	}
	f.reviewScopeCalls++
	repo.ReviewScope.Include, repo.ReviewScope.Exclude = normalize(body.Include), normalize(body.Exclude)
	writeJSON(w, http.StatusOK, repo)
}

// removeCodeReviewRepository removes the enrollment and unlinks the
// applications linked to the repository.
func (f *fakeAPI) removeCodeReviewRepository(w http.ResponseWriter, r *http.Request) {
	repo, ok := f.reviewRepos[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	f.reviewRemoves++
	delete(f.reviewRepos, repo.Id)
	for _, app := range f.linkedApplications(repo) {
		f.setGitRepository(app, nil, nil)
	}
	writeJSON(w, http.StatusOK, repo)
}

// linkedApplications returns the applications linked to the enrolled
// repository, matched by repository rather than ID, since the contract
// doesn't relate the link's ID to the enrollment's.
func (f *fakeAPI) linkedApplications(enrolled *heist.CodeReviewRepository) []*heist.Application {
	var apps []*heist.Application
	for _, app := range f.apps {
		if linked := app.GitRepository; linked != nil && string(linked.Provider) == string(enrolled.Provider) &&
			linked.Owner == enrolled.Owner && ptrValue(linked.Project) == ptrValue(enrolled.Project) && linked.Name == enrolled.Name {
			apps = append(apps, app)
		}
	}
	return apps
}

// setGitRepository sets the application's repository link. The SDK models
// the repository as an anonymous struct, so it is set from JSON.
func (f *fakeAPI) setGitRepository(app *heist.Application, repo map[string]any, subPath *string) {
	data, _ := json.Marshal(map[string]any{"gitRepository": repo, "gitSubPath": subPath})
	app.GitRepository, app.GitSubPath = nil, nil
	if err := json.Unmarshal(data, app); err != nil {
		panic(err)
	}
}

func ptrValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (f *fakeAPI) createDocumentationUploadURL(w http.ResponseWriter, r *http.Request) {
	var body heist.CreateApplicationDocumentationUploadUrlJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Filename == "" || body.ContentLength < 1 {
		writeError(w, http.StatusBadRequest, "invalid")
		return
	}
	fileID := uuid.NewString()
	f.uploads[fileID] = nil
	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":          fileID,
		"uploadUrl":       f.url + "/storage/" + fileID,
		"expiresAt":       "2026-11-23T01:00:00Z",
		"requiredHeaders": []map[string]string{{"name": "Content-Type", "value": "application/octet-stream"}},
	})
}

// storeUpload accepts a file PUT to a signed upload URL. Like storage, it
// needs the required headers and not a Heist access token.
func (f *fakeAPI) storeUpload(w http.ResponseWriter, r *http.Request, fileID string) {
	content, ok := f.uploads[fileID]
	if !ok || content != nil || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Content-Type") != "application/octet-stream" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.uploads[fileID], _ = io.ReadAll(r.Body)
	w.WriteHeader(http.StatusOK)
}

func (f *fakeAPI) addDocumentation(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	if _, ok := f.apps[appID]; !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.AddApplicationDocumentationJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var docType heist.AddApplicationDocumentationJSONBodyDocumentationType
	if body.DocumentationType != nil {
		docType = *body.DocumentationType
	}
	switch docType {
	case heist.AddApplicationDocumentationJSONBodyDocumentationTypeUrl:
		if body.Url == nil || body.FileId != nil {
			writeError(w, http.StatusBadRequest, "invalid")
			return
		}
	case heist.AddApplicationDocumentationJSONBodyDocumentationTypeFile:
		if body.FileId == nil || body.Url != nil || f.uploads[*body.FileId] == nil {
			writeError(w, http.StatusBadRequest, "invalid")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid")
		return
	}
	f.documentationAdds++
	doc := &heist.ApplicationDocumentation{
		Id:                uuid.NewString(),
		ApplicationId:     appID,
		DocumentationType: heist.ApplicationDocumentationDocumentationType(docType),
		Url:               body.Url,
		Context:           body.Context,
		Status:            heist.ApplicationDocumentationStatusPending,
		CreatedAt:         "2026-11-23T00:00:00Z",
		UpdatedAt:         "2026-11-23T00:00:00Z",
	}
	f.docs[doc.Id] = doc
	writeJSON(w, http.StatusCreated, map[string]any{"documentation": doc, "workflowId": "workflow-" + doc.Id})
}

func (f *fakeAPI) deleteDocumentation(w http.ResponseWriter, r *http.Request) {
	app, ok := f.apps[r.PathValue("id")]
	doc, docOK := f.docs[r.PathValue("documentationId")]
	if !ok || !docOK || doc.ApplicationId != app.Id {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(f.docs, doc.Id)
	writeJSON(w, http.StatusOK, f.applicationDetail(app))
}

// listApplications filters applications like the API and returns one page,
// ordered by URL. Like the API, parentApplicationId also matches the parent
// itself.
func (f *fakeAPI) listApplications(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	parent := q.Get("parentApplicationId")
	page, size := 1, 25
	if v := q.Get("page"); v != "" {
		page, _ = strconv.Atoi(v)
	}
	if v := q.Get("size"); v != "" {
		size, _ = strconv.Atoi(v)
	}
	if page < 1 || size < 1 || size > 100 {
		writeError(w, http.StatusBadRequest, "invalid_page")
		return
	}
	if page == 2 && f.discoverWhilePaging {
		id := uuid.NewString()
		f.apps[id] = &heist.Application{
			Id: id, Url: "https://a-" + id + ".example.com/", CreatedAt: "2026-11-23T00:00:00Z",
			Domain: "example.com", ParentApplicationIds: []string{},
		}
	}
	matches := []heist.Application{}
	for _, app := range f.apps {
		if v := q.Get("inScope"); v != "" && v != strconv.FormatBool(app.InScope) ||
			q.Get("rootOnly") == "true" && len(app.ParentApplicationIds) > 0 ||
			q.Get("requiresReview") != "" && q.Get("requiresReview") != strconv.FormatBool(app.RequiresReview) ||
			parent != "" && app.Id != parent && !slices.Contains(app.ParentApplicationIds, parent) ||
			!strings.Contains(strings.ToLower(app.Url), strings.ToLower(q.Get("search"))) {
			continue
		}
		matches = append(matches, *app)
	}
	slices.SortFunc(matches, func(a, b heist.Application) int { return strings.Compare(a.Url, b.Url) })
	start := min((page-1)*size, len(matches))
	end := min(start+size, len(matches))
	writeJSON(w, http.StatusOK, map[string]any{"items": matches[start:end], "page": page, "size": size, "total": len(matches)})
}

func (f *fakeAPI) updateApplicationScope(w http.ResponseWriter, r *http.Request) {
	app, ok := f.apps[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if f.failScope {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	var body heist.UpdateApplicationScopeJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f.scopeCalls++
	app.InScope = body.InScope
	writeJSON(w, http.StatusOK, heist.ApplicationScopeResult{Application: *app})
}

func (f *fakeAPI) createScopeRule(w http.ResponseWriter, r *http.Request) {
	var body heist.CreateScopeRuleJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule := &heist.ScopeRule{
		Id:        uuid.NewString(),
		Pattern:   body.Pattern,
		Action:    heist.ScopeRuleAction(body.Action),
		CreatedAt: "2026-11-23T00:00:00Z",
		UpdatedAt: "2026-11-23T00:00:00Z",
	}
	f.rules[rule.Id] = rule
	writeJSON(w, http.StatusCreated, rule)
}

func (f *fakeAPI) getScopeRule(w http.ResponseWriter, r *http.Request) {
	rule, ok := f.rules[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (f *fakeAPI) deleteScopeRule(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.rules[r.PathValue("id")]; !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(f.rules, r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// fakeCredential is a stored credential with the secrets the API never
// returns, so tests can check what the provider sent.
type fakeCredential struct {
	heist.Credential
	secrets map[string]string
}

func (f *fakeAPI) listCredentials(w http.ResponseWriter, _ *http.Request) {
	creds := []heist.Credential{}
	for _, c := range f.creds {
		creds = append(creds, c.Credential)
	}
	writeJSON(w, http.StatusOK, creds)
}

// createCredentialRequest holds the fields of the create request's union
// members that the fake reads. The SDK models the request as a union with no
// fields of its own.
type createCredentialRequest struct {
	Type           string       `json:"type"`
	ApplicationIds *[]uuid.UUID `json:"applicationIds"`
	LoginUrl       *string      `json:"loginUrl"`
	Instructions   *string      `json:"instructions"`
	CustomHeaders  *[]struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"customHeaders"`
	Basic *struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"basic"`
	Email *struct {
		Email string `json:"email"`
	} `json:"email"`
	Sms *struct {
		Phone       string  `json:"phone"`
		PhonePrefix *string `json:"phonePrefix"`
	} `json:"sms"`
	ApiKey *struct {
		ApiKey     string `json:"apiKey"`
		HeaderName string `json:"headerName"`
	} `json:"apiKey"`
	Custom *struct {
		Email   *string `json:"email"`
		Phone   *string `json:"phone"`
		Secrets *[]struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"secrets"`
	} `json:"custom"`
}

func (f *fakeAPI) createCredential(w http.ResponseWriter, r *http.Request) {
	var body createCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Without applicationIds the API links every in-scope root; the
	// provider must always send an empty list.
	if body.ApplicationIds == nil || len(*body.ApplicationIds) != 0 {
		writeError(w, http.StatusBadRequest, "applicationIds must be []")
		return
	}
	c := &fakeCredential{
		Credential: heist.Credential{
			Id:           uuid.NewString(),
			Type:         heist.CredentialType(body.Type),
			LoginUrl:     body.LoginUrl,
			Instructions: body.Instructions,
			Applications: []credentialLink{},
		},
		secrets: map[string]string{},
	}
	h := &c.Hint
	if body.CustomHeaders != nil {
		for _, hdr := range *body.CustomHeaders {
			c.secrets["header:"+hdr.Name] = hdr.Value
		}
	}
	switch body.Type {
	case "BASIC", "HTTP_BASIC":
		h.Username = &body.Basic.Username
		c.setPassword(body.Basic.Password)
	case "EMAIL":
		h.Email = &body.Email.Email
	case "SMS":
		h.Phone = &body.Sms.Phone
		prefix := "+1"
		if body.Sms.PhonePrefix != nil {
			prefix = *body.Sms.PhonePrefix
		}
		h.PhonePrefix = &prefix
	case "API_KEY":
		masked := "****" + body.ApiKey.ApiKey[len(body.ApiKey.ApiKey)-2:]
		h.MaskedKey, h.HeaderName = &masked, &body.ApiKey.HeaderName
		c.secrets["apiKey"] = body.ApiKey.ApiKey
	case "CUSTOM":
		// Like the API, assign an available Heist phone when none is set.
		phone := "+15550000001"
		if body.Custom.Phone != nil {
			phone = *body.Custom.Phone
		}
		h.Email, h.Phone = body.Custom.Email, &phone
		names := []string{}
		for _, s := range *body.Custom.Secrets {
			names = append(names, s.Name)
			c.secrets[s.Name] = s.Value
		}
		h.SecretNames = &names
	case "GOOGLE":
	default:
		writeError(w, http.StatusBadRequest, "type not supported by the fake")
		return
	}
	f.creds[c.Id] = c
	writeJSON(w, http.StatusCreated, c.Credential)
}

func (c *fakeCredential) setPassword(password string) {
	n := float32(len(password))
	c.Hint.PasswordLength = &n
	c.secrets["password"] = password
}

func (f *fakeAPI) credentialOptions(w http.ResponseWriter, _ *http.Request) {
	f.optionsCalls++
	// Like the API, return the first email no credential uses yet. It is
	// reserved only when a credential is saved with it.
	used := map[string]bool{}
	for _, c := range f.creds {
		if c.Hint.Email != nil {
			used[*c.Hint.Email] = true
		}
	}
	var email string
	for n := 1; email == "" || used[email]; n++ {
		email = fmt.Sprintf("tester-%d@tester.heisthq.com", n)
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": email, "phoneNumbers": []string{"+15550000001"}})
}

func (f *fakeAPI) getCredential(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, c.Credential)
}

// deleteCredential unlinks the credential from every application, choosing
// successor primaries like unlinkCredential, then deletes it.
func (f *fakeAPI) deleteCredential(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(f.creds, c.Id)
	for _, l := range c.Applications {
		if l.IsPrimary {
			f.promoteSuccessor(l.Id, l.EntityId)
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (f *fakeAPI) updateCustomCredential(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.UpdateCustomCredentialJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || c.Type != heist.CredentialTypeCUSTOM {
		writeError(w, http.StatusBadRequest, "invalid")
		return
	}
	f.customCalls++
	secrets := map[string]string{}
	names := []string{}
	for _, s := range *body.Secrets {
		names = append(names, s.Name)
		switch {
		case s.Value != nil:
			secrets[s.Name] = *s.Value
		case c.secrets[s.Name] != "":
			secrets[s.Name] = c.secrets[s.Name]
		default:
			writeError(w, http.StatusBadRequest, "new secret "+s.Name+" needs a value")
			return
		}
	}
	c.secrets = secrets
	c.Hint.SecretNames = &names
	// Like the API, keep the email and phone of an existing CUSTOM
	// credential.
	c.Instructions = body.Instructions
	writeJSON(w, http.StatusOK, c.Credential)
}

func (f *fakeAPI) setCredentialPassword(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.SetCredentialPasswordJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid")
		return
	}
	f.passwordCalls++
	c.setPassword(body.Password)
	writeJSON(w, http.StatusOK, c.Credential)
}

// fakeDomain is a workspace domain with its verification token, which the
// API never returns directly.
type fakeDomain struct {
	heist.Domain
	token string
}

// addDomain seeds a domain, as Heist adds one when it first sees an
// application on it, and returns its ID.
func (f *fakeAPI) addDomain(name string, autoInclude bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := &fakeDomain{Domain: heist.Domain{
		Id: uuid.NewString(), Domain: name, AutoInclude: autoInclude,
		CreatedAt: "2026-11-23T00:00:00Z", UpdatedAt: "2026-11-23T00:00:00Z",
	}}
	f.domains[d.Id] = d
	return d.Id
}

func (f *fakeAPI) listDomains(w http.ResponseWriter, _ *http.Request) {
	domains := []heist.Domain{}
	for _, d := range f.domains {
		domains = append(domains, d.Domain)
	}
	writeJSON(w, http.StatusOK, domains)
}

func (f *fakeAPI) getDomain(w http.ResponseWriter, r *http.Request) {
	d, ok := f.domains[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, d.Domain)
}

func (f *fakeAPI) updateDomainAutoInclude(w http.ResponseWriter, r *http.Request) {
	d, ok := f.domains[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.UpdateDomainAutoIncludeJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f.autoIncludeCalls++
	d.AutoInclude = body.AutoInclude
	writeJSON(w, http.StatusOK, d.Domain)
}

// getVerificationChallenge returns the issued challenge without issuing one,
// or null when none has been issued.
func (f *fakeAPI) getVerificationChallenge(w http.ResponseWriter, r *http.Request) {
	d, ok := f.domains[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if d.token == "" {
		writeJSON(w, http.StatusOK, nil)
		return
	}
	writeJSON(w, http.StatusOK, d.challenge())
}

// requestVerificationChallenge issues a challenge, or returns the existing
// one: like the service, the token never changes once issued.
func (f *fakeAPI) requestVerificationChallenge(w http.ResponseWriter, r *http.Request) {
	d, ok := f.domains[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	f.challengeRequests++
	if d.token == "" {
		d.token = uuid.NewString()
	}
	writeJSON(w, http.StatusOK, d.challenge())
}

func (d *fakeDomain) challenge() heist.DomainVerificationChallenge {
	return heist.DomainVerificationChallenge{
		DomainId:    d.Id,
		Domain:      d.Domain.Domain,
		RecordType:  "TXT",
		RecordName:  "_challenge." + d.Domain.Domain,
		RecordValue: d.token,
		Verified:    d.Verified,
	}
}

// token implements the OAuth 2.0 client_credentials grant with HTTP Basic
// client authentication, as the Heist token endpoint does.
func (f *fakeAPI) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok || id != testClientID || secret != testClientSecret || r.PostFormValue("grant_type") != "client_credentials" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	f.exchanges++
	token := fmt.Sprintf("issued-token-%d", f.exchanges)
	f.issued[token] = true
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 1})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": http.StatusText(status)}})
}

// credentialLink is a credential's direct link to an application.
type credentialLink = struct {
	EntityId  string   `json:"entityId"`
	Id        string   `json:"id"`
	IsPrimary bool     `json:"isPrimary"`
	RoleLevel *float32 `json:"roleLevel"`
	Url       string   `json:"url"`
}

// appLinks returns every direct link to the application, sorted by
// credential ID so that choices between equal links are deterministic.
func (f *fakeAPI) appLinks(appID string) []*credentialLink {
	ids := slices.Sorted(maps.Keys(f.creds))
	var links []*credentialLink
	for _, id := range ids {
		c := f.creds[id]
		for i := range c.Applications {
			if c.Applications[i].Id == appID {
				links = append(links, &c.Applications[i])
			}
		}
	}
	return links
}

// level is a link's privilege level, with null as the lowest.
func level(l *credentialLink) float32 {
	if l.RoleLevel == nil {
		return float32(math.Inf(-1))
	}
	return *l.RoleLevel
}

// linkCredential follows the service's lane rules: entityId joins that lane,
// isCrossWorkspace starts a new one, and neither joins the main lane, or
// starts it as primary when the application has no links. The link goes to
// the bottom of its lane. Linking an already-linked credential returns it
// unchanged.
func (f *fakeAPI) linkCredential(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.LinkCredentialJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	appID := body.ApplicationId.String()
	app, ok := f.apps[appID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	f.linkCalls++
	if slices.ContainsFunc(c.Applications, func(l credentialLink) bool { return l.Id == appID }) {
		writeJSON(w, http.StatusOK, c.Credential)
		return
	}
	links := f.appLinks(appID)
	entity := uuid.NewString()
	switch {
	case body.EntityId != nil:
		entity = body.EntityId.String()
		if !slices.ContainsFunc(links, func(l *credentialLink) bool { return l.EntityId == entity }) {
			writeError(w, http.StatusBadRequest, "unknown_entity")
			return
		}
	case body.IsCrossWorkspace != nil && *body.IsCrossWorkspace:
	default:
		for _, l := range links {
			if l.IsPrimary {
				entity = l.EntityId
			}
		}
	}
	var bottom float32
	for i, l := range slices.DeleteFunc(slices.Clone(links), func(l *credentialLink) bool { return l.EntityId != entity || l.RoleLevel == nil }) {
		if i == 0 || *l.RoleLevel-1 < bottom {
			bottom = *l.RoleLevel - 1
		}
	}
	c.Applications = append(c.Applications, credentialLink{
		EntityId: entity, Id: appID, IsPrimary: len(links) == 0, RoleLevel: &bottom, Url: app.Url,
	})
	writeJSON(w, http.StatusOK, c.Credential)
}

// unlinkCredential removes a link, keeping the credential. A removed primary
// is succeeded from the same lane if possible, otherwise from another lane.
func (f *fakeAPI) unlinkCredential(w http.ResponseWriter, r *http.Request) {
	c, ok := f.creds[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.UnlinkCredentialJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	appID := body.ApplicationId.String()
	f.linkCalls++
	i := slices.IndexFunc(c.Applications, func(l credentialLink) bool { return l.Id == appID })
	if i < 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	removed := c.Applications[i]
	c.Applications = slices.Delete(c.Applications, i, i+1)
	if removed.IsPrimary {
		f.promoteSuccessor(appID, removed.EntityId)
	}
	writeJSON(w, http.StatusOK, c.Credential)
}

// promoteSuccessor makes the most privileged link in the lane the primary,
// or the most privileged link in another lane when the lane is empty.
func (f *fakeAPI) promoteSuccessor(appID, entity string) {
	var best *credentialLink
	for _, sameLane := range []bool{true, false} {
		for _, l := range f.appLinks(appID) {
			if (l.EntityId == entity) == sameLane && (best == nil || level(l) > level(best)) {
				best = l
			}
		}
		if best != nil {
			best.IsPrimary = true
			return
		}
	}
}

// reorderCredentials orders one complete lane, most privileged first. In the
// main lane, the first credential becomes the primary.
func (f *fakeAPI) reorderCredentials(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	if _, ok := f.apps[appID]; !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var body heist.ReorderApplicationCredentialsJSONBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.OrderedCredentialIds) == 0 {
		writeError(w, http.StatusBadRequest, "invalid")
		return
	}
	f.linkCalls++
	byCredential := map[string]*credentialLink{}
	for _, id := range slices.Sorted(maps.Keys(f.creds)) {
		for i := range f.creds[id].Applications {
			if l := &f.creds[id].Applications[i]; l.Id == appID {
				byCredential[id] = l
			}
		}
	}
	first, ok := byCredential[body.OrderedCredentialIds[0].String()]
	if !ok {
		writeError(w, http.StatusBadRequest, "not_linked")
		return
	}
	entity := first.EntityId
	lane := 0
	for _, l := range byCredential {
		if l.EntityId == entity {
			lane++
		}
	}
	seen := map[string]bool{}
	for _, id := range body.OrderedCredentialIds {
		l, ok := byCredential[id.String()]
		if !ok || l.EntityId != entity || seen[id.String()] {
			writeError(w, http.StatusBadRequest, "not_one_complete_lane")
			return
		}
		seen[id.String()] = true
	}
	if len(seen) != lane {
		writeError(w, http.StatusBadRequest, "not_one_complete_lane")
		return
	}
	main := false
	for id := range seen {
		main = main || byCredential[id].IsPrimary
	}
	result := []heist.Credential{}
	for i, id := range body.OrderedCredentialIds {
		l := byCredential[id.String()]
		lvl := float32(len(body.OrderedCredentialIds) - i)
		l.RoleLevel = &lvl
		if main {
			l.IsPrimary = i == 0
		}
		result = append(result, f.creds[id.String()].Credential)
	}
	writeJSON(w, http.StatusOK, result)
}
