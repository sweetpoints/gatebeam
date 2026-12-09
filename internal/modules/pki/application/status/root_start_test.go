package status_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"gatebeam/internal/modules/pki/application"
	app "gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	"gatebeam/internal/platform/transaction"
	"golang.org/x/crypto/ocsp"
)

// rootStartScope is a transaction scope without a database.
type rootStartScope struct{ ctx context.Context }

func (s rootStartScope) Context() context.Context { return s.ctx }

// rootStartRunner runs each function in a rootStartScope.
type rootStartRunner struct{}

func (rootStartRunner) Within(ctx context.Context, f func(transaction.Scope) error) error {
	return f(rootStartScope{ctx})
}

// rootStartRepository returns registered as the registered intermediate DER
// and counts the root CRLs it is asked to accept.
type rootStartRepository struct {
	registered []byte
	accepted   int
}

func (r *rootStartRepository) IssuerDER(transaction.Scope, domain.IssuerID) ([]byte, error) {
	return r.registered, nil
}

func (r *rootStartRepository) AcceptRootCRL(transaction.Scope, app.RootCRL) error {
	r.accepted++
	return nil
}

// TestRootStatusStartRefusesAnotherRegisteredIntermediate starts root status
// with the intermediate's DER registered, and with other DER registered.
func TestRootStatusStartRefusesAnotherRegisteredIntermediate(t *testing.T) {
	dir := t.TempDir()
	online := filepath.Join(dir, "online")
	if e := (pkicrypto.Bootstrapper{}).Generate(t.Context(), application.BootstrapCommand{RootDirectory: filepath.Join(dir, "offline"), OnlineDirectory: online, RootName: "start root", IntermediateName: "start issuer", StatusOrigin: "http://status.internal.test"}); e != nil {
		t.Fatal(e)
	}
	issuer, e := pkicrypto.LoadIssuer(pkicrypto.Config{CertificateFile: filepath.Join(online, "issuer.pem"), RootFile: filepath.Join(online, "root.pem"), SignerFile: filepath.Join(online, "issuer.age"), IdentityFile: filepath.Join(online, "identity.agekey")})
	if e != nil {
		t.Fatal(e)
	}
	root, e := pkicrypto.LoadRootStatus(issuer, filepath.Join(online, "root-ocsp.pem"), filepath.Join(online, "root-ocsp.age"), filepath.Join(online, "identity.agekey"), filepath.Join(online, "root.crl.der"))
	if e != nil {
		t.Fatal(e)
	}
	request, e := ocsp.CreateRequest(issuer.Certificate, root.Root, nil)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := ocsp.ParseRequest(request)
	if e != nil {
		t.Fatal(e)
	}
	id := app.CertID{Hash: parsed.HashAlgorithm.String(), NameHash: parsed.IssuerNameHash, KeyHash: parsed.IssuerKeyHash, Serial: domain.Serial(fmt.Sprintf("%040x", parsed.SerialNumber))}
	for _, tc := range []struct {
		name       string
		registered []byte
		refused    bool
	}{
		{"the intermediate", issuer.Certificate.Raw, false},
		{"other DER", []byte("other intermediate"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &rootStartRepository{registered: tc.registered}
			service := app.NewRoot(rootStartRunner{}, repo, root)
			started := service.Start(t.Context())
			crl, crlErr := service.ReadRootCRL(t.Context())
			response, ocspErr := service.OCSP(t.Context(), id)
			if !tc.refused {
				if started != nil || crlErr != nil || ocspErr != nil {
					t.Fatal("root status with the intermediate registered:", started, crlErr, ocspErr)
				}
				if r, e := ocsp.ParseResponse(response, root.Root); e != nil || r.Status != ocsp.Good || len(crl) == 0 {
					t.Fatal("root status with the intermediate registered answered", e)
				}
				return
			}
			if started == nil {
				t.Fatal("root status started with other DER registered for the intermediate")
			}
			if !errors.Is(crlErr, app.ErrNoRootCRL) || !errors.Is(ocspErr, app.ErrNoRootCRL) || repo.accepted != 0 {
				t.Fatalf("after a refused start: root CRL error %v, root OCSP error %v, %d root CRLs accepted; want ErrNoRootCRL for both and none accepted", crlErr, ocspErr, repo.accepted)
			}
		})
	}
}
