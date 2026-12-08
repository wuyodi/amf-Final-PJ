package n2relay

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func handoffACK(h socketHandoff) ([]byte, error) {
	identity, err := handoffIdentity(h)
	if err != nil {
		return nil, err
	}
	ack := append([]byte("ACK2"), h.nonce[:]...)
	return append(ack, identity...), nil
}

// A successful ACK confirms retention at that instant, not ongoing peer liveness.
// Each channel carries one exchange at a time; failure requires closing it.
func replicateHandoff(c *net.UnixConn, h socketHandoff, timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("handoff timeout must be positive")
	}
	if _, err := rand.Read(h.nonce[:]); err != nil {
		return err
	}
	want, err := handoffACK(h)
	if err != nil {
		return err
	}
	if err = c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer c.SetDeadline(time.Time{})
	if err = sendHandoff(c, h); err != nil {
		return err
	}
	ack := make([]byte, len(want)+1)
	n, _, flags, _, err := c.ReadMsgUnix(ack, nil)
	if err != nil {
		return err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || !bytes.Equal(ack[:n], want) {
		return errors.New("standby ACK does not match this transfer and socket state")
	}
	return nil
}

// The returned holder must stay alive until explicitly retired or handed over.
// On ACK failure, release only these FD references, never shutdown the sockets.
func acceptHandoff(c *net.UnixConn, timeout time.Duration) (socketHandoff, error) {
	return acceptHandoffChecked(c, timeout, nil)
}

func acceptHandoffChecked(c *net.UnixConn, timeout time.Duration, validate func(socketHandoff) error) (socketHandoff, error) {
	if timeout <= 0 {
		return socketHandoff{}, errors.New("handoff timeout must be positive")
	}
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return socketHandoff{}, err
	}
	defer c.SetDeadline(time.Time{})
	h, err := receiveHandoff(c)
	if err != nil {
		return socketHandoff{}, err
	}
	fail := func(err error) (socketHandoff, error) { h.close(); return socketHandoff{}, err }
	if validate != nil {
		if err = validate(h); err != nil {
			return fail(err)
		}
	}
	if h.nonce == [16]byte{} {
		return fail(errors.New("handoff ACK requires a transfer nonce"))
	}
	ack, err := handoffACK(h)
	if err != nil {
		return fail(err)
	}
	n, err := c.Write(ack)
	if err != nil {
		return fail(err)
	}
	if n != len(ack) {
		return fail(io.ErrShortWrite)
	}
	return h, nil
}
