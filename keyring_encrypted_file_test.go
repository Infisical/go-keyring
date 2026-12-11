package keyring

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExpandTilde(t *testing.T) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("Should not fail, got: %s", err)
	}

	cases := map[string]string{
		"~/infisical-keyring":    filepath.Join(homeDir, "infisical-keyring"),
		"~/a/b":                  filepath.Join(homeDir, "a", "b"),
		"relative/dir":           "relative/dir",
		"~other/infisical":       "~other/infisical",
		"/abs/infisical-keyring": "/abs/infisical-keyring",
	}
	if runtime.GOOS == "windows" {
		cases[`~\infisical-keyring`] = filepath.Join(homeDir, "infisical-keyring")
	}

	for in, want := range cases {
		got, err := ExpandTilde(in)
		if err != nil {
			t.Errorf("ExpandTilde(%q) should not fail, got: %s", in, err)
		}
		if got != want {
			t.Errorf("ExpandTilde(%q) = %q, want %q", in, got, want)
		}
	}
}

// The file vault must live in the home directory, not under the working directory.
func TestEncryptedFileStoreDirIsAbsolute(t *testing.T) {
	dir, err := ExpandTilde(encryptedFileStoreDir)
	if err != nil {
		t.Fatalf("Should not fail, got: %s", err)
	}
	if !filepath.IsAbs(dir) {
		t.Errorf("Expected an absolute path, got %q", dir)
	}
}
