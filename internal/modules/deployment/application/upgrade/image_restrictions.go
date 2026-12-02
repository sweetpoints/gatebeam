package upgrade

import (
	"errors"
	"regexp"
	"strings"
)

var ErrImageRestricted = errors.New("upgrade paused: image digest is restricted")
var ErrImageRestrictionsUnavailable = errors.New("upgrade paused: image restrictions could not be verified")

type ImageRestriction struct {
	Digest   string `json:"digest"`
	Advisory string `json:"advisory"`
	Action   string `json:"action"`
	Evidence string `json:"evidence"`
}

var fullImageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var cveAdvisory = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func (r ImageRestriction) Valid() bool {
	evidence := strings.TrimSpace(r.Evidence)
	return fullImageDigest.MatchString(r.Digest) &&
		len(r.Advisory) <= 32 && cveAdvisory.MatchString(r.Advisory) &&
		(r.Action == "block" || r.Action == "clear") &&
		len(evidence) > 0 && len(evidence) <= 2048
}

func ImageDigests(images map[string]string) ([]string, error) {
	digests := make([]string, 0, len(images))
	for _, image := range images {
		repo, digest, ok := strings.Cut(image, "@")
		if !ok || repo == "" || !fullImageDigest.MatchString(digest) {
			return nil, ErrInvalid
		}
		digests = append(digests, digest)
	}
	return digests, nil
}
