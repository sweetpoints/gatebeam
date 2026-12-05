package domain

import (
	"strconv"
	"strings"
)

// Destination is the part of a channel that decides where and how its secret
// is presented. The Telegram sender posts to a fixed provider origin and ignores
// the SMTP fields, so a Telegram destination is its kind alone.
type Destination struct {
	Kind, Host        string
	Port              int
	TLSMode, Username string
}

func (c Channel) Destination() Destination {
	if c.Kind != "smtp" {
		return Destination{Kind: c.Kind}
	}
	return Destination{Kind: c.Kind, Host: c.Host, Port: c.Port, TLSMode: c.TLSMode, Username: c.Username}
}

// SecretLabel is the seal label of a channel secret entered for this
// destination. channelID is the channel row's key. Each value is written with
// its byte length, so distinct inputs never share a label, and values are not
// escaped, so the label of every channel Validate accepts stays well under the
// secret store's label limit.
func (d Destination) SecretLabel(channelID string) string {
	var b strings.Builder
	b.WriteString("notification/channel-destination/v1:")
	for _, v := range []string{channelID, d.Kind, d.Host, strconv.Itoa(d.Port), d.TLSMode, d.Username} {
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
		b.WriteByte(',')
	}
	return b.String()
}

// LegacySecretLabel is the seal label that earlier releases used, bound to the
// channel key alone. Delivery never opens a secret under it; role verification
// and maintenance accept it until the secret is bound to its destination.
func LegacySecretLabel(channelID string) string {
	return "notification/channel/" + channelID
}
