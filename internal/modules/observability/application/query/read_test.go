package query

import (
	"context"
	"errors"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
	"slices"
	"testing"
	"time"
)

// readLog records, in order, the calls the fakes below receive: "require"
// for each RequireWithin that allowed, "denied" for each that refused, the
// jobs store's "job", "result" and "fetch" reads, and "expire" for each
// ExpireLocalWithin.
type readLog []string

func (l *readLog) add(call string) { *l = append(*l, call) }

// before reports whether call a occurs and its first occurrence precedes
// call b's first occurrence, b also occurring.
func (l readLog) before(a, b string) bool {
	i, j := slices.Index(l, a), slices.Index(l, b)
	return i >= 0 && j >= 0 && i < j
}

type txCounter struct{ calls int }

func (t *txCounter) Within(ctx context.Context, f func(transaction.Scope) error) error {
	t.calls++
	return f(memoryScope{ctx})
}

type recordingSecurity struct {
	log  *readLog
	deny bool
}

func (s recordingSecurity) RequireWithin(transaction.Scope, ActorRef, []string) error {
	if s.deny {
		s.log.add("denied")
		return domain.ErrDenied
	}
	s.log.add("require")
	return nil
}

// readJobs stores one job. Its ExpireLocalWithin turns a coordinating job
// into a succeeded one. results counts the FetchWithin and ResultWithin calls.
// When read is set, ResultWithin reports that job instead; when gone is set,
// it reports the job missing.
type readJobs struct {
	log     *readLog
	in      Input
	rows    []domain.QueryRow
	results int
	read    *Job
	gone    bool
}

func (j *readJobs) SubmitWithin(transaction.Scope, ActorRef, Filter) (Job, error) {
	return Job{}, errors.New("unexpected submit")
}
func (j *readJobs) FetchWithin(transaction.Scope, string) (Input, []domain.QueryRow, error) {
	j.log.add("fetch")
	j.results++
	return j.in, j.rows, nil
}
func (j *readJobs) JobWithin(transaction.Scope, string) (Input, error) {
	j.log.add("job")
	return j.in, nil
}
func (j *readJobs) ResultWithin(_ transaction.Scope, _ string, offset, limit int) (Result, error) {
	j.log.add("result")
	j.results++
	if j.gone {
		return Result{}, domain.ErrDenied
	}
	job := j.in.Job
	if j.read != nil {
		job = *j.read
	}
	from, to := min(offset, len(j.rows)), min(offset+limit, len(j.rows))
	return Result{Job: job, Rows: j.rows[from:to], Count: len(j.rows)}, nil
}
func (j *readJobs) ClaimWithin(transaction.Scope) (Input, bool, error) {
	return Input{}, false, errors.New("unexpected claim")
}
func (j *readJobs) CompleteWithin(transaction.Scope, Input, []domain.QueryRow, string) error {
	return errors.New("unexpected complete")
}
func (j *readJobs) ExpireLocalWithin(_ transaction.Scope, id string) error {
	if id != j.in.Job.ID {
		return errors.New("expected the read job")
	}
	j.log.add("expire")
	if j.in.Job.State == "coordinating" {
		j.in.Job.State = "succeeded"
	}
	return nil
}

var readOwner = ActorRef{UserID: "owner", AuthVersion: 1, CredentialKind: "token", CredentialID: "token-a"}

// readFixture returns a Service over a job of readOwner in state with 101
// stored rows, and the fakes behind it.
func readFixture(state string, deny bool) (*Service, *txCounter, *readJobs, *readLog) {
	log := &readLog{}
	rows := make([]domain.QueryRow, 101)
	for i := range rows {
		rows[i].Status = 200 + i
	}
	jobs := &readJobs{log: log, rows: rows, in: Input{
		Job:    Job{ID: "job", State: state, ExpiresAt: time.Now().Add(time.Minute)},
		Actor:  readOwner,
		Filter: Filter{SiteIDs: []string{"site"}},
	}}
	tx := &txCounter{}
	return New(tx, recordingSecurity{log: log, deny: deny}, jobs), tx, jobs, log
}

func TestDownloadAndFetchReadResultOnceAfterAuthorization(t *testing.T) {
	s, tx, jobs, log := readFixture("succeeded", false)
	rows, e := s.Download(t.Context(), readOwner, "job")
	if e != nil || !slices.Equal(rows, jobs.rows) {
		t.Fatalf("download returned %d rows, %v; want the %d stored rows", len(rows), e, len(jobs.rows))
	}
	if tx.calls != 1 || jobs.results != 1 || !log.before("require", "result") || slices.Contains(*log, "expire") {
		t.Fatalf("download ran %d transactions and %d result reads with calls %v; want one of each, the read after an allowing RequireWithin, and no ExpireLocalWithin", tx.calls, jobs.results, *log)
	}

	s, tx, jobs, log = readFixture("succeeded", false)
	page, e := s.Fetch(t.Context(), readOwner, "job", "100")
	if e != nil || !slices.Equal(page.Rows, jobs.rows[100:]) || page.Cursor != "" {
		t.Fatalf("fetch at cursor 100 returned %d rows, cursor %q, %v; want the last stored row and no cursor", len(page.Rows), page.Cursor, e)
	}
	if tx.calls != 1 || jobs.results != 1 || slices.Contains(*log, "fetch") || !log.before("require", "result") || slices.Contains(*log, "expire") {
		t.Fatalf("fetch ran %d transactions and %d result reads with calls %v; want one of each, a ResultWithin read after an allowing RequireWithin, and no FetchWithin or ExpireLocalWithin", tx.calls, jobs.results, *log)
	}
}

func TestDownloadAndFetchFinalizeCoordinatingJobAfterAuthorization(t *testing.T) {
	s, tx, jobs, log := readFixture("coordinating", false)
	rows, e := s.Download(t.Context(), readOwner, "job")
	if e != nil || !slices.Equal(rows, jobs.rows) {
		t.Fatalf("download of a coordinating job returned %d rows, %v; want the %d stored rows once it is finalized", len(rows), e, len(jobs.rows))
	}
	if tx.calls != 1 || jobs.results != 1 || !log.before("require", "expire") || !log.before("expire", "result") {
		t.Fatalf("download ran %d transactions and %d result reads with calls %v; want one of each, with ExpireLocalWithin after an allowing RequireWithin and before the read", tx.calls, jobs.results, *log)
	}

	s, tx, jobs, log = readFixture("coordinating", false)
	page, e := s.Fetch(t.Context(), readOwner, "job", "")
	if e != nil || page.Job.State != "succeeded" || len(page.Rows) != 100 {
		t.Fatalf("fetch of a coordinating job returned state %q and %d rows, %v; want succeeded and 100 rows", page.Job.State, len(page.Rows), e)
	}
	if tx.calls != 1 || jobs.results != 1 || !log.before("require", "expire") || !log.before("expire", "result") {
		t.Fatalf("fetch ran %d transactions and %d result reads with calls %v; want one of each, with ExpireLocalWithin after an allowing RequireWithin and before the read", tx.calls, jobs.results, *log)
	}
}

func TestDownloadAndFetchReadNoResultWhenAccessDenied(t *testing.T) {
	for _, state := range []string{"succeeded", "coordinating"} {
		s, _, jobs, log := readFixture(state, true)
		rows, e := s.Download(t.Context(), readOwner, "job")
		if !errors.Is(e, domain.ErrDenied) || rows != nil || jobs.results != 0 || slices.Contains(*log, "expire") {
			t.Errorf("denied download of a %s job returned %d rows, %v, after calls %v; want ErrDenied, no rows, no result read and no ExpireLocalWithin", state, len(rows), e, *log)
		}
		s, _, jobs, log = readFixture(state, true)
		page, e := s.Fetch(t.Context(), readOwner, "job", "")
		if !errors.Is(e, domain.ErrDenied) || page.Rows != nil || jobs.results != 0 || slices.Contains(*log, "expire") {
			t.Errorf("denied fetch of a %s job returned %d rows, %v, after calls %v; want ErrDenied, no rows, no result read and no ExpireLocalWithin", state, len(page.Rows), e, *log)
		}
	}
}

func TestDownloadAndFetchRequireExactOwningCredential(t *testing.T) {
	for name, a := range map[string]ActorRef{
		"UserID":         {UserID: "other", AuthVersion: 1, CredentialKind: "token", CredentialID: "token-a"},
		"AuthVersion":    {UserID: "owner", AuthVersion: 2, CredentialKind: "token", CredentialID: "token-a"},
		"CredentialKind": {UserID: "owner", AuthVersion: 1, CredentialKind: "session", CredentialID: "token-a"},
		"CredentialID":   {UserID: "owner", AuthVersion: 1, CredentialKind: "token", CredentialID: "token-b"},
	} {
		s, _, jobs, _ := readFixture("succeeded", false)
		rows, e := s.Download(t.Context(), a, "job")
		if !errors.Is(e, domain.ErrDenied) || rows != nil || jobs.results != 0 {
			t.Errorf("download by an actor with another %s returned %d rows, %v, after %d result reads; want ErrDenied, no rows and no result read", name, len(rows), e, jobs.results)
		}
		s, _, jobs, _ = readFixture("succeeded", false)
		page, e := s.Fetch(t.Context(), a, "job", "")
		if !errors.Is(e, domain.ErrDenied) || page.Rows != nil || jobs.results != 0 {
			t.Errorf("fetch by an actor with another %s returned %d rows, %v, after %d result reads; want ErrDenied, no rows and no result read", name, len(page.Rows), e, jobs.results)
		}
	}
}

func TestDownloadRefusesJobThatChangesBeforeItsRead(t *testing.T) {
	for name, change := range map[string]func(*readJobs){
		"cancelled": func(j *readJobs) { j.read = &Job{ID: "job", State: "cancelled", ExpiresAt: j.in.Job.ExpiresAt} },
		"expired": func(j *readJobs) {
			j.read = &Job{ID: "job", State: "succeeded", ExpiresAt: time.Now().Add(-time.Second)}
		},
	} {
		s, _, jobs, _ := readFixture("succeeded", false)
		change(jobs)
		if rows, e := s.Download(t.Context(), readOwner, "job"); !errors.Is(e, domain.ErrIncomplete) || rows != nil {
			t.Errorf("download of a job %s by the time of its read returned %d rows, %v; want ErrIncomplete and no rows", name, len(rows), e)
		}
	}
	s, _, jobs, _ := readFixture("succeeded", false)
	jobs.gone = true
	if rows, e := s.Download(t.Context(), readOwner, "job"); !errors.Is(e, domain.ErrDenied) || rows != nil {
		t.Errorf("download of a job missing by the time of its read returned %d rows, %v; want ErrDenied and no rows", len(rows), e)
	}
}
