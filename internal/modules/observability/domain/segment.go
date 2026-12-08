package domain

import "time"

// Segment.Path is a controlled-volume basename, never an absolute/API path.
type Segment struct {
	NodeID                string
	ID, Path, Fingerprint string
	Offset                int64
	Size                  int64
	Closed                bool
}
type Cursor struct {
	SegmentID   string
	Offset      int64
	Fingerprint string
	Anchor      string
	Dropping    bool
}
type Read struct {
	End                       int64
	Dropping                  bool
	Invalid, Schema, Oversize int64
	Checksum                  string
	Anchor                    string
	Events                    []Event
	// NewestUnattributed is the newest time among the read's lines that
	// NewUnattributed accepted, and zero when it read none. Those lines are
	// neither Events nor counted as Invalid, Schema or Oversize.
	NewestUnattributed time.Time
}

// NewestTime returns the newest time among the read's Events and
// NewestUnattributed, and zero when the read has neither.
func (r Read) NewestTime() time.Time {
	newest := r.NewestUnattributed
	for _, event := range r.Events {
		if event.Time.After(newest) {
			newest = event.Time
		}
	}
	return newest
}
