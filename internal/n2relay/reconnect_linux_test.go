package n2relay

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/free5gc/sctp"
)

func TestRetainedBackendReplacement(t *testing.T) {
	for _, mode := range []string{"success", "already-disconnected", "changed-setup", "missing-ack"} {
		t.Run(mode, func(t *testing.T) {
			success := mode == "success" || mode == "already-disconnected"
			front, gnb := retainedDial(t)
			listener := listen(t)
			back, _ := retainedConnection(t, listener.Addr().(*sctp.SCTPAddr))
			oldAMF := accept(t, listener)
			h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
			t.Cleanup(h.close)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			owner, err := acquireRelayOwner(dir, h)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.file.Close()
			oldIdentity := owner.identity
			sender, receiver := handoffPair(t)
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if mode == "already-disconnected" {
				oldAMF.Close()
			}
			done := make(chan error, 1)
			go func() { done <- runRetained(ctx, &h, owner, listener.Addr().(*sctp.SCTPAddr), sender, time.Second) }()
			request := fixture(t, setupHex)
			request.stream = 2
			if mode != "already-disconnected" {
				send(t, gnb, request)
				expect(t, ctx, oldAMF, request)
				oldAMF.Close()
			}
			newAMF := accept(t, listener)
			expect(t, ctx, newAMF, fixture(t, setupHex))
			response := fixture(t, responseHex)
			if mode == "changed-setup" {
				response.data = bytes.Replace(response.data, []byte("AMF"), []byte("NEW"), 1)
			}
			send(t, newAMF, response)
			var standby socketHandoff
			if success {
				standby, err = acceptHandoff(receiver, time.Second)
			}
			if mode == "missing-ack" {
				standby, err = receiveHandoff(receiver)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer standby.close()
			if success {
				send(t, gnb, request)
				expect(t, ctx, newAMF, request)
				response.stream = 3
				send(t, newAMF, response)
				expect(t, ctx, gnb, response)
				cancel()
			}
			err = <-done
			if success {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("forwarder failed: %v", err)
				}
				if owner.identity == oldIdentity {
					t.Fatal("backend identity not updated")
				}
				owner.file.Close()
				next, err := acquireRelayOwner(dir, standby)
				if err != nil {
					t.Fatal(err)
				}
				next.file.Close()
			} else {
				if err == nil {
					t.Fatal("unsafe replacement accepted")
				}
				state, err := os.ReadFile(filepath.Join(dir, "relay-owner.lock"))
				if err != nil {
					t.Fatal(err)
				}
				if string(state) != "1"+oldIdentity {
					t.Fatal("failed replacement published ready state")
				}
			}
		})
	}
}
