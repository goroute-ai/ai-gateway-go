package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyA2AProtoDigests_RepoParity(t *testing.T) {
	root := filepath.Join("..", "..")
	size, err := verifyA2AProtoDigests(root)
	if err != nil {
		t.Fatalf("expected committed A2A protobuf digests to match, got: %v", err)
	}
	if size <= 0 {
		t.Fatalf("expected positive a2a.pb.go byte size, got %d", size)
	}
}

func TestVerifyA2AProtoDigests_MismatchDetection(t *testing.T) {
	writeFixture := func(t *testing.T, protoContent, pbContent, manifestOverride string) string {
		t.Helper()
		tmpDir := t.TempDir()
		protoPath := filepath.Join(tmpDir, filepath.FromSlash(a2aProtoRelPath))
		pbPath := filepath.Join(tmpDir, filepath.FromSlash(a2aPbRelPath))
		digestPath := filepath.Join(tmpDir, filepath.FromSlash(a2aDigestRelPath))

		for _, dir := range []string{filepath.Dir(protoPath), filepath.Dir(pbPath)} {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
		}
		if err := os.WriteFile(protoPath, []byte(protoContent), 0o600); err != nil {
			t.Fatalf("write proto: %v", err)
		}
		if err := os.WriteFile(pbPath, []byte(pbContent), 0o600); err != nil {
			t.Fatalf("write pb: %v", err)
		}

		manifest := manifestOverride
		if manifest == "" {
			protoSum := sha256.Sum256([]byte(protoContent))
			pbSum := sha256.Sum256([]byte(pbContent))
			manifest = fmt.Sprintf("%s  %s\n%s  %s\n",
				hex.EncodeToString(protoSum[:]), a2aProtoRelPath,
				hex.EncodeToString(pbSum[:]), a2aPbRelPath,
			)
		}
		if err := os.WriteFile(digestPath, []byte(manifest), 0o600); err != nil {
			t.Fatalf("write digest manifest: %v", err)
		}
		return tmpDir
	}

	t.Run("valid manifest passes", func(t *testing.T) {
		root := writeFixture(t, "syntax = \"proto3\";\n", "package pb\n", "")
		size, err := verifyA2AProtoDigests(root)
		if err != nil {
			t.Fatalf("expected valid digests to pass, got: %v", err)
		}
		if size != int64(len("package pb\n")) {
			t.Fatalf("unexpected pb size %d", size)
		}
	})

	t.Run("detects proto source drift", func(t *testing.T) {
		root := writeFixture(t, "syntax = \"proto3\";\n", "package pb\n", "")
		protoPath := filepath.Join(root, filepath.FromSlash(a2aProtoRelPath))
		if err := os.WriteFile(protoPath, []byte("syntax = \"proto3\";\n// modified\n"), 0o600); err != nil {
			t.Fatalf("mutate proto: %v", err)
		}
		err := func() error {
			_, err := verifyA2AProtoDigests(root)
			return err
		}()
		if err == nil {
			t.Fatal("expected mismatch error when a2a.proto drifts, got nil")
		}
		if !strings.Contains(err.Error(), a2aProtoRelPath) {
			t.Fatalf("expected error to reference %s, got: %v", a2aProtoRelPath, err)
		}
	})

	t.Run("detects generated pb drift", func(t *testing.T) {
		root := writeFixture(t, "syntax = \"proto3\";\n", "package pb\n", "")
		pbPath := filepath.Join(root, filepath.FromSlash(a2aPbRelPath))
		if err := os.WriteFile(pbPath, []byte("package pb\n// stale\n"), 0o600); err != nil {
			t.Fatalf("mutate pb: %v", err)
		}
		_, err := verifyA2AProtoDigests(root)
		if err == nil {
			t.Fatal("expected mismatch error when a2a.pb.go drifts, got nil")
		}
		if !strings.Contains(err.Error(), a2aPbRelPath) {
			t.Fatalf("expected error to reference %s, got: %v", a2aPbRelPath, err)
		}
	})

	t.Run("detects missing manifest", func(t *testing.T) {
		_, err := verifyA2AProtoDigests(t.TempDir())
		if err == nil {
			t.Fatal("expected error when digest manifest is missing, got nil")
		}
	})

	t.Run("detects malformed manifest line", func(t *testing.T) {
		root := writeFixture(t, "syntax = \"proto3\";\n", "package pb\n", "not-a-valid-line\n")
		_, err := verifyA2AProtoDigests(root)
		if err == nil {
			t.Fatal("expected error for malformed digest manifest, got nil")
		}
	})
}
