package domain

import (
	"testing"
	"time"
)

func TestReadNewestTimeCoversEventsAndUnattributedLines(t *testing.T) {
	older, newer := time.Date(2026, 11, 7, 0, 0, 1, 0, time.UTC), time.Date(2026, 11, 7, 0, 0, 2, 0, time.UTC)
	cases := []struct {
		name string
		read Read
		want time.Time
	}{
		{"neither", Read{}, time.Time{}},
		{"events only", Read{Events: []Event{{Time: newer}, {Time: older}}}, newer},
		{"unattributed only", Read{NewestUnattributed: older}, older},
		{"newer event", Read{Events: []Event{{Time: older}, {Time: newer}}, NewestUnattributed: older}, newer},
		{"newer unattributed line", Read{Events: []Event{{Time: older}}, NewestUnattributed: newer}, newer},
	}
	for _, c := range cases {
		if got := c.read.NewestTime(); !got.Equal(c.want) {
			t.Errorf("%s: newest time = %v, want %v", c.name, got, c.want)
		}
	}
}
