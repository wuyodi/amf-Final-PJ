package context

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHAWriteFailureStopsTransaction(t *testing.T) {
	if directory := os.Getenv("AMF_HA_TEST_WRITE_FAILURE_DIR"); directory != "" {
		store := &haStore{dir: directory, fingerprint: "test", nextTMSI: 1, nextNGAP: 1, nextStatus: 1}
		activeHA.Store(store)
		end := HATransaction()
		if err := os.WriteFile(filepath.Join(directory, "business-started"), []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		end()
		return
	}
	for _, boundary := range []string{"dirty", "checkpoint.json"} {
		t.Run(boundary, func(t *testing.T) {
			dir := t.TempDir()
			// A directory in place of a file deterministically fails atomic rename, even as root.
			if err := os.Mkdir(filepath.Join(dir, boundary), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHAWriteFailureStopsTransaction$")
			cmd.Env = append(os.Environ(), "AMF_HA_TEST_WRITE_FAILURE_DIR="+dir)
			output, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatal("write failure did not stop process")
			}
			message := "HA cannot persist transaction boundary"
			if boundary == "checkpoint.json" {
				message = "HA checkpoint write failed"
			}
			if !strings.Contains(string(output), message) {
				t.Fatalf("unexpected failure: %s", output)
			}
			if _, err := os.Stat(filepath.Join(dir, "dirty")); err != nil {
				t.Fatal("lost dirty boundary", err)
			}
			if boundary == "dirty" {
				if _, err := os.Stat(filepath.Join(dir, "business-started")); !os.IsNotExist(err) {
					t.Fatal("business operation ran without durable dirty marker")
				}
			}
			if _, err := (&haStore{dir: dir}).load(); err == nil {
				t.Fatal("failed transaction became recoverable")
			}
		})
	}
}
