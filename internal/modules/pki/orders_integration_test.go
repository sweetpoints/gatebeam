//go:build integration

package pki_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"gatebeam/internal/modules/pki"
	"gatebeam/internal/modules/pki/application"
	acmeapp "gatebeam/internal/modules/pki/application/acme"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	platformpg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	fixture "gatebeam/tests/fixtures/deployment"
	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type ownerSecurity struct{ tx transaction.Runner }

func (s ownerSecurity) Within(ctx context.Context, _ application.ActorRef, fn func(transaction.Scope) error) error {
	return s.tx.Within(ctx, fn)
}

// TestCAServerNewOrdersDeleteDeadOrdersAndRefuseANewOrderPastTheDefaultLimits
// builds the CA through NewServer on the CA runtime login of the deployment
// privilege fixture, registers one account through it with lego, and then
// makes only lego new-order calls.
func TestCAServerNewOrdersDeleteDeadOrdersAndRefuseANewOrderPastTheDefaultLimits(t *testing.T) {
	db := testkit.Postgres(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	schema := db.Config().ConnConfig.RuntimeParams["search_path"]
	login := fixture.RuntimeRoles(t, db)["ca"]
	dsn, err := url.Parse(os.Getenv("GATEBEAM_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	dsn.User = url.UserPassword(login.Name, login.Password)
	params := dsn.Query()
	params.Set("search_path", schema)
	dsn.RawQuery = params.Encode()
	runtime, err := pgxpool.New(ctx, dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := pki.CheckCARole(ctx, runtime); err != nil {
		t.Fatal("CA runtime login:", err)
	}

	dir := t.TempDir()
	offline, online := filepath.Join(dir, "offline"), filepath.Join(dir, "online")
	statusOrigin := "http://127.0.0.1:9"
	if err := pki.BootstrapOffline(ctx, application.BootstrapCommand{RootDirectory: offline, OnlineDirectory: online, RootName: "test offline root", IntermediateName: "test online issuer", StatusOrigin: statusOrigin}); err != nil {
		t.Fatal(err)
	}
	issuer, err := pkicrypto.LoadIssuer(pkicrypto.Config{CertificateFile: filepath.Join(online, "issuer.pem"), RootFile: filepath.Join(online, "root.pem"), SignerFile: filepath.Join(online, "issuer.age"), IdentityFile: filepath.Join(online, "identity.agekey")})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"server.internal.test"}
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	defer server.Close()
	ca, err := pki.NewServer(pki.Config{
		ServerNames: names, ClientNames: []string{"client.internal.test"}, ValidationNetworks: []string{"10.0.0.0/24"},
		Origin: server.URL, IdentityFile: filepath.Join(online, "identity.agekey"),
		RootOCSPCertificateFile: filepath.Join(online, "root-ocsp.pem"), RootOCSPSignerFile: filepath.Join(online, "root-ocsp.age"),
		StatusOrigin: statusOrigin, RootCRLFile: filepath.Join(online, "root.crl.der"),
	}, runtime, issuer)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = ca

	recipient, err := os.ReadFile(filepath.Join(online, "recipient.txt"))
	if err != nil {
		t.Fatal(err)
	}
	grants, err := pki.NewGrants(db, ownerSecurity{platformpg.NewRunner(db)}, strings.TrimSpace(string(recipient)), pki.GrantConfig{ServerNames: names, ClientNames: []string{"client.internal.test"}})
	if err != nil {
		t.Fatal(err)
	}
	actor := application.ActorRef{UserID: "admin"}
	grant, err := grants.Authorize(ctx, actor, application.GrantSpec{Names: names, Purpose: domain.ServerAuth, Directory: "server", Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := grants.IssueEAB(ctx, actor, grant.ID)
	if err != nil {
		t.Fatal(err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lego, err := api.New(server.Client(), "gatebeam-test", server.URL+"/acme/server/directory", "", accountKey)
	if err != nil {
		t.Fatal("Lego directory:", err)
	}
	account, err := lego.Accounts.NewEAB(ctx, legoacme.Account{TermsOfServiceAgreed: true}, binding.KeyID, binding.HMAC)
	if err != nil {
		t.Fatal("Lego EAB registration:", err)
	}
	accountID := account.Location[strings.LastIndex(account.Location, "/")+1:]

	// seed stores n invalid orders of the account, whose dead-order retention
	// ended a day ago, as the database owner.
	seed := func(n int) {
		t.Helper()
		created := time.Now().Add(-acmeapp.DeadOrderRetention - 24*time.Hour)
		if _, err := db.Exec(ctx, `INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision,created_at)
			SELECT 'dead-'||gen_random_uuid(),$1,'server','{server.internal.test}','serverAuth','invalid',$3,'[]',1,$3
			FROM generate_series(1,$2)`, accountID, n, created); err != nil {
			t.Fatal(err)
		}
	}
	// dead counts the stored orders that are not valid and are older than the
	// dead-order retention.
	dead := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM pki_orders WHERE status<>'valid' AND created_at<$1`, time.Now().Add(-acmeapp.DeadOrderRetention)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	backlog := 2*acmeapp.DeadOrderBatch + 3
	seed(backlog)
	for i := range acmeapp.OrdersPerWindow {
		seed(1)
		if _, err := lego.Orders.New(ctx, names, nil); err != nil {
			t.Fatalf("new-order %d: %v", i+1, err)
		}
		backlog = max(0, backlog+1-acmeapp.DeadOrderBatch)
		if n := dead(); n != backlog {
			t.Fatalf("after new-order %d, %d dead orders older than seven days are stored, want %d", i+1, n, backlog)
		}
	}
	_, err = lego.Orders.New(ctx, names, nil)
	if _, ok := errors.AsType[*legoacme.RateLimitedError](err); !ok {
		t.Fatal("new-order past the default limits:", err)
	}
	var stored int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pki_orders WHERE account_id=$1`, accountID).Scan(&stored); err != nil || stored != acmeapp.OrdersPerWindow {
		t.Fatalf("%d orders stored, want %d (%v)", stored, acmeapp.OrdersPerWindow, err)
	}
}
