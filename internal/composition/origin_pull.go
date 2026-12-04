package composition

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gatebeam/internal/modules/certificates"
	"gatebeam/internal/modules/certificates/infrastructure/cloudflare"
	"gatebeam/internal/modules/certificates/infrastructure/lego"
	"gatebeam/internal/platform/bootstrap"
	processlife "gatebeam/internal/platform/lifecycle"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startOriginPullRenewal(ctx context.Context, cfg bootstrap.Config, db *pgxpool.Pool) func() {
	if len(cfg.OriginPullRenewals) == 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		client := cloudflare.NewOriginPullClient(lego.HTTPClient())
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			if roleAccepts(ctx, processlife.GlobalJobs) {
				health := "ready"
				for _, policy := range cfg.OriginPullRenewals {
					if err := renewOriginPull(ctx, cfg, db, client, policy); err != nil {
						if !errors.Is(err, cloudflare.ErrOriginPullPending) {
							health = "degraded"
						} else if health == "ready" {
							health = "pending"
						}
					}
				}
				if state := processlife.FromContext(ctx); state != nil {
					state.SetDetail("origin_pull_renewal", health)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return cancel
}

func renewOriginPull(ctx context.Context, cfg bootstrap.Config, db *pgxpool.Pool, client *cloudflare.OriginPullClient, policy bootstrap.OriginPullRenewal) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// One writer per zone across the existing workers. The lock is released
	// by PostgreSQL on rollback, process death or connection loss.
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(end)
	}()
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "gatebeam/origin-pull/"+policy.ZoneID).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return cloudflare.ErrOriginPullPending
	}
	key, err := readOriginPullFile(policy.PrivateKeyFile, true)
	if err != nil {
		return err
	}
	defer clear(key)
	token, err := readOriginPullFile(policy.TokenFile, true)
	if err != nil {
		return err
	}
	defer clear(token)
	trust, err := readOriginPullFile(policy.TrustFile, false)
	if err != nil {
		return err
	}
	certificate, err := currentOriginPullCertificate(ctx, cfg, db, policy, key, trust)
	if err != nil {
		return err
	}
	return client.Rotate(ctx, cloudflare.OriginPullRotation{
		ZoneID: policy.ZoneID, Identity: policy.Identity, Hostnames: policy.Hostnames,
		Token: strings.TrimSpace(string(token)), Certificate: certificate, Key: key, Trust: trust,
	}, time.Now())
}

func currentOriginPullCertificate(ctx context.Context, cfg bootstrap.Config, db *pgxpool.Pool, policy bootstrap.OriginPullRenewal, key, trust []byte) ([]byte, error) {
	cert, err := readOriginPullFile(policy.CertificateFile, false)
	if err == nil {
		if block, _ := pem.Decode(cert); block != nil && block.Type == "CERTIFICATE" {
			if leaf, err := x509.ParseCertificate(block.Bytes); err == nil && time.Until(leaf.NotAfter) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
				return cert, nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err := readOriginPullFile(policy.EABFile, true)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var eab struct {
		KeyID     string `json:"kid"`
		HMAC      string `json:"hmac"`
		Directory string `json:"directory"`
	}
	if json.Unmarshal(raw, &eab) != nil || eab.KeyID == "" || eab.HMAC == "" || eab.Directory != "client" {
		return nil, errors.New("origin pull requires an authorized client EAB file")
	}
	transportTrust, err := readOriginPullFile(cfg.CertificateACMETransportTrustFile, false)
	if err != nil {
		return nil, err
	}
	cert, err = certificates.ObtainPrivateTLS(ctx, certificates.PrivateTLSRequest{
		Origin: cfg.CAOrigin, Email: policy.Email, KeyID: eab.KeyID, HMAC: eab.HMAC,
		Purpose: "clientAuth", Names: []string{policy.Identity}, PrivateKey: key, TransportTrust: transportTrust,
		IssuedTrust: trust, IncludeCommonName: true,
	}, clusterHTTPChallenges(cfg, db))
	if err != nil {
		return nil, err
	}
	if err := publishOriginPullFile(policy.CertificateFile, cert); err != nil {
		return nil, err
	}
	return cert, nil
}

func readOriginPullFile(path string, secret bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
		return nil, errors.New("origin pull renewal input unavailable")
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 ||
		(secret && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("origin pull renewal input unavailable")
	}
	return os.ReadFile(path)
}

func publishOriginPullFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("private origin pull certificate directory unavailable")
	}
	file, err := os.CreateTemp(dir, ".origin-pull-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("persist origin pull certificate: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}
