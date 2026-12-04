package cloudflare

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOriginPullRotationConfirmAndRetryWithoutTouchingOtherHostnames(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test signer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	const identity = "client.example.test"
	old, _ := originPullFixture(t, ca, caKey, identity, 2, now, 3*time.Hour)
	next, key := originPullFixture(t, ca, caKey, identity, 3, now, 22*time.Hour)
	other, _ := originPullFixture(t, ca, caKey, "other.example.test", 4, now, 3*time.Hour)
	const oldID = "10000000-0000-0000-0000-000000000001"
	const nextID = "10000000-0000-0000-0000-000000000002"
	const otherID = "10000000-0000-0000-0000-000000000003"
	const zoneID = "1234567890abcdef1234567890abcdef"
	const root = "/zones/" + zoneID + "/origin_tls_client_auth/hostnames"
	records := []originPullCertificate{{oldID, string(old)}, {otherID, string(other)}}
	hosts := map[string]string{"a.example.test": oldID, "b.example.test": oldID, "unrelated.example.test": otherID}
	uploads, writes := 0, 0
	pending := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("incorrect credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var result any
		switch {
		case r.Method == http.MethodGet && r.URL.Path == root+"/certificates":
			result = records
		case r.Method == http.MethodPost && r.URL.Path == root+"/certificates":
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["certificate"] != string(next) || body["private_key"] != string(key) {
				t.Error("incorrect upload material")
			}
			uploads++
			record := originPullCertificate{nextID, string(next)}
			records = append(records, record)
			// Provider committed the upload but the receipt was lost.
			if uploads == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			result = record
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, root+"/"):
			name := strings.TrimPrefix(r.URL.Path, root+"/")
			state := "active"
			if pending {
				state = "pending_deployment"
			}
			result = originPullAssociation{CertificateID: hosts[name], Enabled: hosts[name] != "", Hostname: name, Status: state}
		case r.Method == http.MethodPut && r.URL.Path == root:
			var body struct{ Config []originPullAssociation }
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Config) != 2 {
				t.Error("unexpected hostname update")
			}
			for _, binding := range body.Config {
				if binding.Hostname == "unrelated.example.test" || !binding.Enabled || binding.CertificateID != nextID {
					t.Errorf("unexpected association: %+v", binding)
				}
				hosts[binding.Hostname] = binding.CertificateID
			}
			writes++
			result = body.Config
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}))
	defer server.Close()
	client := &OriginPullClient{client: server.Client(), base: server.URL}
	rotation := OriginPullRotation{ZoneID: zoneID, Identity: identity, Token: "fixture-token",
		Hostnames: []string{"a.example.test", "b.example.test"}, Certificate: next, Key: key, Trust: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	wrong := rotation
	wrong.Hostnames = []string{"a.example.test", "unrelated.example.test"}
	if err := client.Rotate(context.Background(), wrong, now); !errors.Is(err, ErrOriginPull) || uploads != 0 || writes != 0 {
		t.Fatalf("another identity had side effects: %v", err)
	}
	if err := client.Rotate(context.Background(), rotation, now); !errors.Is(err, ErrOriginPull) || uploads != 1 || writes != 0 {
		t.Fatalf("lost receipt result: %v", err)
	}
	if err := client.Rotate(context.Background(), rotation, now); !errors.Is(err, ErrOriginPullPending) || uploads != 1 || writes != 1 {
		t.Fatalf("retry did not reuse the uploaded leaf: %v", err)
	}
	pending = true
	if err := client.Rotate(context.Background(), rotation, now); !errors.Is(err, ErrOriginPullPending) || writes != 1 {
		t.Fatalf("pending deployment was retried or confirmed: %v", err)
	}
	pending = false
	if err := client.Rotate(context.Background(), rotation, now); err != nil || uploads != 1 || writes != 1 ||
		hosts["unrelated.example.test"] != otherID {
		t.Fatalf("readback did not confirm rotation: %v", err)
	}
}

func originPullFixture(t *testing.T, ca *x509.Certificate, signer *ecdsa.PrivateKey, identity string, serial int64, now time.Time, lifetime time.Duration) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: identity}, DNSNames: []string{identity},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})
}
