package n2relay

import (
	"net"
	"testing"
	"time"
)

func TestStandbyCanBeRebuiltWithSameSockets(t *testing.T) {
	h := retainedFixture(t)
	want, err := handoffIdentity(h)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		sender, receiver := handoffPair(t)
		done := make(chan error, 1)
		go func() { done <- replicateHandoff(sender, h, time.Second) }()
		copy, err := acceptHandoff(receiver, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			copy.close()
			t.Fatal(err)
		}
		got, err := handoffIdentity(copy)
		if err != nil || got != want {
			copy.close()
			t.Fatalf("wrong retained state: %v", err)
		}
		copy.close()
		receiver.Close()
		sender.Close()
	}
}

func TestReplayACKCannotConfirmNewTransfer(t *testing.T) {
	h := retainedFixture(t)
	sender, receiver := handoffPair(t)
	peerDone := make(chan error, 1)
	go func() {
		first, err := receiveHandoff(receiver)
		if err != nil {
			peerDone <- err
			return
		}
		defer first.close()
		ack, err := handoffACK(first)
		if err != nil {
			peerDone <- err
			return
		}
		if _, err = receiver.Write(ack); err != nil {
			peerDone <- err
			return
		}
		second, err := receiveHandoff(receiver)
		if err != nil {
			peerDone <- err
			return
		}
		defer second.close()
		_, err = receiver.Write(ack)
		peerDone <- err
	}()
	if err := replicateHandoff(sender, h, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := replicateHandoff(sender, h, time.Second); err == nil {
		t.Fatal("old ACK accepted for a new transfer")
	}
	if err := <-peerDone; err != nil {
		t.Fatal(err)
	}
}

func TestHandoffACKRejectsWrongStateAndMissingPeer(t *testing.T) {
	for _, mode := range []string{"wrong-state", "oversized", "no-ack"} {
		t.Run(mode, func(t *testing.T) {
			h := retainedFixture(t)
			sender, receiver := handoffPair(t)
			done := make(chan error, 1)
			go func() { done <- replicateHandoff(sender, h, 100*time.Millisecond) }()
			copy, err := receiveHandoff(receiver)
			if err != nil {
				t.Fatal(err)
			}
			defer copy.close()
			ack, err := handoffACK(copy)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "wrong-state":
				ack[len(ack)-1] ^= 1
			case "oversized":
				ack = append(ack, make([]byte, 100)...)
			}
			if mode != "no-ack" {
				if _, err = receiver.Write(ack); err != nil {
					t.Fatal(err)
				}
			}
			err = <-done
			if err == nil {
				t.Fatal("invalid ACK accepted")
			}
			if mode == "no-ack" {
				if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
					t.Fatalf("expected bounded timeout: %v", err)
				}
			}
		})
	}
}

func TestStandbyRejectsUnboundNonceAndFailedACK(t *testing.T) {
	for _, zero := range []bool{true, false} {
		sender, receiver := handoffPair(t)
		h := retainedFixture(t)
		if !zero {
			h.nonce[0] = 1
		}
		if err := sendHandoff(sender, h); err != nil {
			t.Fatal(err)
		}
		if !zero {
			if err := sender.CloseRead(); err != nil {
				t.Fatal(err)
			}
		}
		copy, err := acceptHandoff(receiver, time.Second)
		if err == nil {
			copy.close()
			t.Fatal("invalid or unacknowledged handoff retained")
		}
		if copy.front != nil || copy.back != nil {
			copy.close()
			t.Fatal("failure exposed socket ownership")
		}
	}
}
