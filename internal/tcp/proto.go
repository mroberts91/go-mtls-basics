// Package tcp contains common TCP message reading and writing
package tcp

import (
	"encoding/binary"
	"fmt"
	"io"
)

const maxFrame = 1 << 20 // 1 MiB cap to bound allocation

// WriteFrame sends a 4-byte big-endian length followed by the payload.
// TCP is a byte stream, so message boundaries must be defined by the protocol.
func WriteFrame(w io.Writer, p []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return nil, fmt.Errorf("frame too large: %d", n)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}
