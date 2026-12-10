// Package id generates random identifiers.
package id

import (
	"crypto/rand"
	"fmt"
)

// NewUUID returns a random (version 4) UUID in canonical lowercase form.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing means the OS is broken. Never fall back to weak randomness.
		panic("id: no secure randomness available: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
