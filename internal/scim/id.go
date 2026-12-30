package scim

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

// idClock is the state that makes IDs from this process strictly increasing.
var idClock struct {
	mu       sync.Mutex
	lastMS   uint64
	sequence uint16 // 12 bits, restarts every millisecond
}

// NewID returns a UUID version 7 (RFC 9562): a 48-bit millisecond
// timestamp, a 12-bit counter and 62 random bits.
//
// Version 7 instead of the usual random version 4 because the IDs are the
// primary key. Time-ordered keys land at the right-hand edge of the B-tree,
// so inserts do not scatter across index pages, and "ORDER BY id" returns
// resources in creation order, which gives pagination a stable order
// without a separate sort column.
//
// The counter (RFC 9562 section 6.2, method 1) orders IDs created within
// the same millisecond. Across several instances of the service the order
// inside one millisecond is arbitrary, which pagination does not mind.
func NewID() string {
	idClock.mu.Lock()
	ms := uint64(time.Now().UnixMilli())
	if ms > idClock.lastMS {
		idClock.lastMS, idClock.sequence = ms, 0
	} else {
		// Same millisecond, or the wall clock stepped backwards: keep the
		// last timestamp and count up. If the counter is exhausted, borrow
		// the next millisecond.
		idClock.sequence++
		if idClock.sequence > 0x0fff {
			idClock.lastMS++
			idClock.sequence = 0
		}
	}
	ms, sequence := idClock.lastMS, idClock.sequence
	idClock.mu.Unlock()

	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], ms<<16|uint64(sequence))
	rand.Read(b[8:])
	b[6] = b[6]&0x0f | 0x70 // version 7
	b[8] = b[8]&0x3f | 0x80 // RFC variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
