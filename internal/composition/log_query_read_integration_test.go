//go:build integration

package composition

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"

	"github.com/google/uuid"
)

// wantError fails the test unless res has status and a body that is only
// the error code, with no attachment header.
func wantError(t *testing.T, what string, res *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body map[string]any
	if json.Unmarshal(res.Body.Bytes(), &body) != nil || res.Code != status || len(body) != 1 || body["code"] != code || res.Header().Get("Content-Disposition") != "" {
		t.Errorf("%s returned %d %.200s with Content-Disposition %q, want %d with only code %s", what, res.Code, res.Body.String(), res.Header().Get("Content-Disposition"), status, code)
	}
}

func TestLogQueryReadsRefuseOtherCredentialsAndLostAccess(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	id := completedLogQuery(t, p, owner, site, accessRows(site, 101))
	h := logQueryAPI(t, p)
	refused := func(name string, r logQueryReader, status int, code string) {
		t.Helper()
		for _, path := range []string{"/log-queries/" + id, "/log-queries/" + id + "/download"} {
			wantError(t, name+": GET "+path, r.get(h, path), status, code)
		}
	}
	if res := owner.get(h, "/log-queries/"+id+"/download"); res.Code != 200 {
		t.Fatalf("owner's download returned %d %s, want 200", res.Code, res.Body.String())
	}

	refused("another account's token", newLogQueryReader(t, p, site), 403, "forbidden")
	refused("a second token of the owner", newLogQueryToken(t, p, owner.actor.UserID, site), 403, "forbidden")
	execSQL(t, p, `DELETE FROM identity_grants WHERE account_id=$1 AND resource_id=$2`, owner.actor.UserID, site)
	refused("owner's token after the account's site grant is removed", owner, 403, "forbidden")
	execSQL(t, p, `INSERT INTO identity_grants(account_id,kind,resource_id)VALUES($1,'site',$2)`, owner.actor.UserID, site)
	execSQL(t, p, `UPDATE identity_tokens SET revoked=true WHERE id=$1`, owner.actor.CredentialID)
	refused("revoked token", owner, 401, "unauthenticated")
}

func TestLogQueryReadOutcomesByJobState(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	other := newLogQueryReader(t, p, site)
	running := claimedLogQuery(t, p, owner, site, nil)
	failed := claimedLogQuery(t, p, owner, site, func(store *repo.Store, sc transaction.Scope, in query.Input) error {
		return store.CompleteWithin(sc, in, nil, "query_failed")
	})
	deleted := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	empty := completedLogQuery(t, p, owner, site, []domain.QueryRow{})
	wantStoredResult(t, p, empty, "[]")
	expired := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	cancelled := submitLogQuery(t, p, owner, site)
	if e := NewHistory(p).Cancel(t.Context(), owner.actor, cancelled); e != nil {
		t.Fatal(e)
	}
	queued := submitLogQuery(t, p, owner, site)
	execSQL(t, p, `DELETE FROM observability_queries WHERE id=$1`, deleted)
	execSQL(t, p, `UPDATE observability_queries SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired)
	h := logQueryAPI(t, p)

	for _, c := range []struct {
		name, id string
		reader   logQueryReader
		status   int
		code     string
	}{
		{"queued job", queued, owner, 409, "query_expired"},
		{"running job", running, owner, 409, "query_expired"},
		{"failed job", failed, owner, 409, "query_expired"},
		{"cancelled job", cancelled, owner, 409, "query_expired"},
		{"expired job", expired, owner, 409, "query_expired"},
		{"deleted job", deleted, owner, 403, "forbidden"},
		{"unknown job", uuid.NewString(), owner, 403, "forbidden"},
		{"malformed job ID", "not-a-job", owner, 400, "invalid_request"},
		{"another account's queued job", queued, other, 403, "forbidden"},
		{"another account's running job", running, other, 403, "forbidden"},
		{"another account's expired job", expired, other, 403, "forbidden"},
	} {
		wantError(t, "download of "+c.name, c.reader.get(h, "/log-queries/"+c.id+"/download"), c.status, c.code)
	}
	if res := owner.get(h, "/log-queries/"+empty+"/download"); res.Code != 200 || res.Body.String() != "[]\n" {
		t.Errorf("download of a succeeded job stored as an empty array returned %d %q, want 200 []", res.Code, res.Body.String())
	}

	for _, c := range []struct {
		name, id string
		reader   logQueryReader
		status   int
		code     string
	}{
		{"expired job", expired, owner, 409, "query_expired"},
		{"deleted job", deleted, owner, 403, "forbidden"},
		{"unknown job", uuid.NewString(), owner, 403, "forbidden"},
		{"malformed job ID", "not-a-job", owner, 400, "invalid_request"},
		{"another account's expired job", expired, other, 403, "forbidden"},
	} {
		wantError(t, "page of "+c.name, c.reader.get(h, "/log-queries/"+c.id), c.status, c.code)
	}
}
