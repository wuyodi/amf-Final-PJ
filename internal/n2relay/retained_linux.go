package n2relay

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

// The lock and journal share one inode, which must never be unlinked during use.
// This fences cooperating local processes; it is not cross-host fencing.
type relayOwner struct {
	file     *os.File
	identity string
	reader   sync.Mutex
}

type retainedReadError struct {
	leg   int
	cause error
}

func (e *retainedReadError) Error() string {
	return fmt.Sprintf("retained leg %d read: %v", e.leg, e.cause)
}
func (e *retainedReadError) Unwrap() error { return e.cause }

func handoffIdentity(h socketHandoff) (string, error) {
	if err := setupState(h.setup, h.response); err != nil {
		return "", err
	}
	hash := sha256.New()
	var first unix.Stat_t
	for i, file := range []*os.File{h.front, h.back} {
		if file == nil {
			return "", errors.New("missing retained socket")
		}
		// Identity survives disconnect; the forwarding loop must observe EOF and
		// recover a backend that died before this owner started polling.
		if err := sctpStream(int(file.Fd())); err != nil {
			return "", err
		}
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return "", err
		}
		if i == 0 {
			first = stat
		} else if first.Dev == stat.Dev && first.Ino == stat.Ino {
			return "", errors.New("retained legs must be different sockets")
		}
		fmt.Fprintf(hash, "%d:%d/", stat.Dev, stat.Ino)
	}
	fmt.Fprintf(hash, "%d:", len(h.setup))
	hash.Write(h.setup)
	hash.Write(h.response)
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func acquireRelayOwner(dir string, h socketHandoff) (*relayOwner, error) {
	identity, err := handoffIdentity(h)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("relay state directory must be private and not a symlink")
	}
	path := filepath.Join(dir, "relay-owner.lock")
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	created := err == nil
	if errors.Is(err, unix.EEXIST) {
		fd, err = unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "relay-owner")
	fail := func(err error) (*relayOwner, error) { file.Close(); return nil, err }
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(err)
	}
	stat, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	if !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		return fail(errors.New("invalid relay owner file"))
	}
	current, err := os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	if !os.SameFile(stat, current) {
		return fail(errors.New("relay owner lock replaced"))
	}
	owner := &relayOwner{file: file, identity: identity}
	if created {
		var n int
		if n, err = file.WriteAt([]byte("0"+identity), 0); err != nil {
			return fail(err)
		}
		if n != 65 {
			return fail(io.ErrShortWrite)
		}
		if err = file.Sync(); err != nil {
			return fail(err)
		}
	} else {
		data, err := io.ReadAll(io.LimitReader(file, 66))
		if err != nil {
			return fail(err)
		}
		if string(data) != "0"+identity {
			return fail(errors.New("relay state is dirty, malformed, or belongs to different sockets"))
		}
	}
	return owner, nil
}

func (o *relayOwner) mark(dirty bool) error {
	value := byte('0')
	if dirty {
		value = '1'
	}
	n, err := o.file.WriteAt([]byte{value}, 0)
	if err != nil {
		return err
	}
	if n != 1 {
		return io.ErrShortWrite
	}
	return o.file.Sync()
}

// forwardRetained borrows the descriptors and never shuts them down. The caller
// retains the owner lock until this function returns. Any I/O ambiguity leaves
// the journal dirty; a successor must refuse to replay that transaction.
func forwardRetained(ctx context.Context, h socketHandoff, owner *relayOwner) error {
	if owner == nil || owner.file == nil {
		return errors.New("retained forwarding requires ownership")
	}
	if !owner.reader.TryLock() {
		return errors.New("retained owner already has a reader")
	}
	defer owner.reader.Unlock()
	identity, err := handoffIdentity(h)
	if err != nil {
		return err
	}
	if owner.identity != identity {
		return errors.New("owner does not match retained sockets")
	}
	state := make([]byte, 65)
	if _, err = owner.file.ReadAt(state, 0); err != nil {
		return err
	}
	if string(state) != "0"+identity {
		return errors.New("retained forwarding requires clean state")
	}
	connections := []*sctp.SCTPConn{sctp.NewSCTPConn(int(h.front.Fd()), nil), sctp.NewSCTPConn(int(h.back.Fd()), nil)}
	for _, conn := range connections {
		if err = configure(conn); err != nil {
			return err
		}
	}
	poll := []unix.PollFd{{Fd: int32(h.front.Fd()), Events: unix.POLLIN}, {Fd: int32(h.back.Fd()), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		_, err = unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		for i := range poll {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if poll[i].Revents == 0 {
				continue
			}
			if err = owner.mark(true); err != nil {
				return err
			}
			packet := readOne(connections[i])
			if packet.err != nil {
				return &retainedReadError{leg: i, cause: packet.err}
			}
			if len(packet.data) > 0 {
				if err = write(connections[1-i], packet); err != nil {
					return fmt.Errorf("retained leg %d write: %w", 1-i, err)
				}
			}
			if err = owner.mark(false); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}
