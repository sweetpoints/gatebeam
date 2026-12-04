package cloudflare

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var ErrOriginPullPending = errors.New("Cloudflare origin pull rotation awaiting confirmation")

var ErrOriginPull = errors.New("Cloudflare origin pull rotation unavailable")
var zoneIdentifier = regexp.MustCompile(`^[a-f0-9]{32}$`)
var certificateIdentifier = regexp.MustCompile(`^[a-f0-9-]{36}$`)

type OriginPullRotation struct {
	ZoneID, Identity, Token string
	Hostnames               []string
	Certificate, Key, Trust []byte
}
type OriginPullClient struct {
	client *http.Client
	base   string
}

func NewOriginPullClient(client *http.Client) *OriginPullClient {
	return &OriginPullClient{client: client, base: "https://api.cloudflare.com/client/v4"}
}

type originPullCertificate struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
}
type originPullAssociation struct {
	CertificateID string `json:"cert_id"`
	Enabled       bool   `json:"enabled"`
	Hostname      string `json:"hostname"`
	Status        string `json:"cert_status,omitempty"`
}

func originPullLeaf(raw []byte) *x509.Certificate {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	leaf, _ := x509.ParseCertificate(block.Bytes)
	return leaf
}

func originPullIdentity(leaf *x509.Certificate, name string) bool {
	return leaf != nil && !leaf.IsCA && len(leaf.Subject.Names) == 1 &&
		leaf.Subject.CommonName == name && len(leaf.DNSNames) == 1 &&
		leaf.DNSNames[0] == name && len(leaf.ExtKeyUsage) == 1 &&
		leaf.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth
}

// Rotate replaces explicitly opted-in hostname associations. Initial onboarding,
// zone-level settings and certificate deletion are operator actions.
func (c *OriginPullClient) Rotate(ctx context.Context, r OriginPullRotation, now time.Time) error {
	if !zoneIdentifier.MatchString(r.ZoneID) || r.Token == "" || len(r.Hostnames) == 0 || len(r.Hostnames) > 100 {
		return ErrOriginPull
	}
	pair, err := tls.X509KeyPair(r.Certificate, r.Key)
	if err != nil {
		return ErrOriginPull
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !originPullIdentity(leaf, r.Identity) {
		return ErrOriginPull
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM(r.Trust) {
		return ErrOriginPull
	}
	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return ErrOriginPull
		}
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return ErrOriginPull
	}
	path := "/zones/" + r.ZoneID + "/origin_tls_client_auth/hostnames"
	certs, err := c.certificates(ctx, r.Token, path)
	if err != nil {
		return err
	}
	var nextID string
	for id, cert := range certs {
		if bytes.Equal(leaf.Raw, cert.Raw) && (nextID == "" || id < nextID) {
			nextID = id
		}
	}
	var changed []originPullAssociation
	seen := make(map[string]bool, len(r.Hostnames))
	for _, name := range r.Hostnames {
		if seen[name] || name == "" || strings.TrimSpace(name) != name {
			return ErrOriginPull
		}
		seen[name] = true
		var current originPullAssociation
		if err := c.request(ctx, r.Token, http.MethodGet, path+"/"+url.PathEscape(name), nil, &current, nil); err != nil {
			return err
		}
		old := certs[current.CertificateID]
		// A just-uploaded version is confirmed only after the corresponding
		// hostname is active. A partial/provider error can be retried safely.
		if current.Hostname != name || !current.Enabled {
			return ErrOriginPull
		}
		if current.Status == "pending_deployment" || current.Status == "initializing" {
			return ErrOriginPullPending
		}
		if current.Status != "active" {
			return ErrOriginPull
		}
		if !originPullIdentity(old, r.Identity) {
			return ErrOriginPull
		}
		if bytes.Equal(leaf.Raw, old.Raw) {
			nextID = current.CertificateID
			continue
		}
		if !leaf.NotAfter.After(old.NotAfter) {
			return ErrOriginPull
		}
		// Compare the authorized issuer key through the actual verified chain.
		// The previous leaf may already be expired: its signature still binds it.
		if !signedByCurrentIssuer(old, chains) {
			return ErrOriginPull
		}
		changed = append(changed, originPullAssociation{Hostname: name, Enabled: true})
	}
	if len(changed) == 0 {
		return nil
	}
	if nextID == "" {
		var result originPullCertificate
		body := map[string]string{"certificate": string(r.Certificate), "private_key": string(r.Key), "bundle_method": "force"}
		if err := c.request(ctx, r.Token, http.MethodPost, path+"/certificates", body, &result, nil); err != nil {
			return err
		}
		if !certificateIdentifier.MatchString(result.ID) {
			return ErrOriginPull
		}
		nextID = result.ID
	}
	for i := range changed {
		changed[i].CertificateID = nextID
	}
	// Successful submission is not deployment confirmation. The next tick
	// re-reads all associations and confirms their active certificate.
	var result []originPullAssociation
	if err := c.request(ctx, r.Token, http.MethodPut, path, map[string]any{"config": changed}, &result, nil); err != nil {
		return err
	}
	return ErrOriginPullPending
}

func signedByCurrentIssuer(leaf *x509.Certificate, chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) > 1 && leaf.CheckSignatureFrom(chain[1]) == nil {
			return true
		}
	}
	return false
}

type originPullPage struct {
	TotalPages int `json:"total_pages"`
}

func (c *OriginPullClient) certificates(ctx context.Context, token, path string) (map[string]*x509.Certificate, error) {
	certs := make(map[string]*x509.Certificate)
	for page := 1; page <= 20; page++ {
		query := url.Values{"page": {strconv.Itoa(page)}, "per_page": {"100"}}
		var entries []originPullCertificate
		var info originPullPage
		if err := c.request(ctx, token, http.MethodGet, path+"/certificates?"+query.Encode(), nil, &entries, &info); err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if leaf := originPullLeaf([]byte(entry.Certificate)); leaf != nil && certificateIdentifier.MatchString(entry.ID) {
				certs[entry.ID] = leaf
			}
		}
		if page >= info.TotalPages {
			return certs, nil
		}
	}
	return nil, ErrOriginPull
}

func (c *OriginPullClient) request(ctx context.Context, token, method, path string, body, result any, info *originPullPage) error {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return ErrOriginPull
		}
		defer clear(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(data))
	if err != nil {
		return ErrOriginPull
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return ErrOriginPull
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return ErrOriginPull
	}
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Info    originPullPage  `json:"result_info"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&envelope) != nil || !envelope.Success ||
		len(envelope.Result) == 0 || json.Unmarshal(envelope.Result, result) != nil {
		return ErrOriginPull
	}
	if info != nil {
		*info = envelope.Info
	}
	return nil
}
