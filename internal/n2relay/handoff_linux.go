package n2relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"

	ngap "github.com/free5gc/ngap/message"
	"golang.org/x/sys/unix"
)

// Only setup metadata crosses this channel, never arbitrary queued UE messages.
const maxHandoffState = 64 << 10
const handoffHeader = 25

type socketHandoff struct {
	nonce           [16]byte
	front, back     *os.File
	setup, response []byte
}

// close releases this process's references without shutting down other holders.
func (h *socketHandoff) close() {
	if h.front != nil {
		h.front.Close()
	}
	if h.back != nil {
		h.back.Close()
	}
}

func setupState(setup, response []byte) error {
	if len(setup) == 0 || len(response) == 0 || len(setup)+len(response)+handoffHeader > maxHandoffState {
		return errors.New("invalid handoff state size")
	}
	request, err := ngap.Parse(setup)
	if err != nil {
		return errors.New("invalid handoff NG Setup request")
	}
	if _, ok := request.(*ngap.NGSetupRequest); !ok {
		return errors.New("handoff requires NG Setup request")
	}
	reply, err := ngap.Parse(response)
	if err != nil {
		return errors.New("invalid handoff NG Setup response")
	}
	if _, ok := reply.(*ngap.NGSetupResponse); !ok {
		return errors.New("handoff requires NG Setup response")
	}
	return nil
}

func handoffChannel(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var check error
	err = raw.Control(func(fd uintptr) {
		kind, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if e != nil || kind != unix.SOCK_SEQPACKET {
			check = errors.New("handoff requires Unix seqpacket channel")
			return
		}
		peer, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil || peer.Uid != uint32(os.Geteuid()) {
			check = errors.New("handoff peer UID mismatch")
		}
	})
	if err != nil {
		return err
	}
	return check
}

func sctpStream(fd int) error {
	for option, want := range map[int]int{unix.SO_TYPE: unix.SOCK_STREAM, unix.SO_DOMAIN: unix.AF_INET, unix.SO_PROTOCOL: unix.IPPROTO_SCTP} {
		got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
		if err != nil || got != want {
			return errors.New("handoff descriptor is not an IPv4 SCTP stream")
		}
	}
	return nil
}

func connectedSCTP(fd int) error {
	if err := sctpStream(fd); err != nil {
		return err
	}
	if _, err := unix.Getpeername(fd); err != nil {
		return fmt.Errorf("handoff socket is not connected: %w", err)
	}
	return nil
}

// sendHandoff does not relinquish ownership. The caller must obtain an ACK and
// fence the old reader before starting a replacement reader.
func sendHandoff(c *net.UnixConn, h socketHandoff) error {
	if err := handoffChannel(c); err != nil {
		return err
	}
	if err := setupState(h.setup, h.response); err != nil {
		return err
	}
	for _, file := range []*os.File{h.front, h.back} {
		if file == nil {
			return errors.New("handoff requires both socket descriptors")
		}
		if err := connectedSCTP(int(file.Fd())); err != nil {
			return err
		}
	}
	payload := make([]byte, handoffHeader, handoffHeader+len(h.setup)+len(h.response))
	payload[0] = 2
	binary.BigEndian.PutUint32(payload[1:5], uint32(len(h.setup)))
	binary.BigEndian.PutUint32(payload[5:9], uint32(len(h.response)))
	copy(payload[9:handoffHeader], h.nonce[:])
	payload = append(append(payload, h.setup...), h.response...)
	rights := unix.UnixRights(int(h.front.Fd()), int(h.back.Fd()))
	n, oobn, err := c.WriteMsgUnix(payload, rights, nil)
	runtime.KeepAlive(h)
	if err == nil && (n != len(payload) || oobn != len(rights)) {
		return io.ErrShortWrite
	}
	return err
}

func receiveHandoff(c *net.UnixConn) (handoff socketHandoff, err error) {
	if err = handoffChannel(c); err != nil {
		return
	}
	payload, ancillary := make([]byte, maxHandoffState), make([]byte, unix.CmsgSpace(2*4))
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var n, oobn, flags int
	var recvErr error
	err = raw.Read(func(fd uintptr) bool {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), payload, ancillary, unix.MSG_CMSG_CLOEXEC)
		return recvErr != unix.EAGAIN && recvErr != unix.EWOULDBLOCK && recvErr != unix.EINTR
	})
	if err != nil {
		return
	}
	if recvErr != nil {
		return handoff, recvErr
	}
	if n == 0 && oobn == 0 {
		return handoff, io.EOF
	}
	var fds []int
	// Collect and close even truncated or rejected rights; never leak received FDs.
	defer func() {
		if err != nil {
			for _, fd := range fds {
				unix.Close(fd)
			}
		}
	}()
	messages, err := unix.ParseSocketControlMessage(ancillary[:oobn])
	if err != nil {
		return
	}
	var controlErr error
	for _, message := range messages {
		rights, e := unix.ParseUnixRights(&message)
		if e != nil {
			controlErr = e
			continue
		}
		fds = append(fds, rights...)
	}
	if controlErr != nil {
		return handoff, controlErr
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(fds) != 2 || n < handoffHeader || payload[0] != 2 {
		return handoff, errors.New("truncated or invalid handoff packet")
	}
	setupSize, responseSize := uint64(binary.BigEndian.Uint32(payload[1:5])), uint64(binary.BigEndian.Uint32(payload[5:9]))
	if setupSize+responseSize+handoffHeader != uint64(n) {
		return handoff, errors.New("handoff length mismatch")
	}
	handoff.setup, handoff.response = payload[handoffHeader:handoffHeader+setupSize], payload[handoffHeader+setupSize:n]
	copy(handoff.nonce[:], payload[9:handoffHeader])
	if err = setupState(handoff.setup, handoff.response); err != nil {
		return
	}
	for _, fd := range fds {
		if err = connectedSCTP(fd); err != nil {
			return
		}
	}
	var frontStat, backStat unix.Stat_t
	if err = unix.Fstat(fds[0], &frontStat); err != nil {
		return
	}
	if err = unix.Fstat(fds[1], &backStat); err != nil {
		return
	}
	if frontStat.Dev == backStat.Dev && frontStat.Ino == backStat.Ino {
		return handoff, errors.New("handoff requires distinct front and back sockets")
	}
	handoff.front, handoff.back = os.NewFile(uintptr(fds[0]), "n2-front"), os.NewFile(uintptr(fds[1]), "n2-back")
	return
}
