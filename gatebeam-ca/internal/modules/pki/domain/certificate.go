package domain

import "time"

// CertificateGrace is added to an issued certificate's notAfter when its
// principal's live certificates are counted.
const CertificateGrace = time.Hour

// IssuedCertificate is committed with its order before any DER is returned.
type IssuedCertificate struct {
	OrderID             string
	IssuerID            IssuerID
	Serial              Serial
	DER, Chain          []byte
	NotBefore, NotAfter time.Time
}
