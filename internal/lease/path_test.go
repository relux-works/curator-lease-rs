package lease

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSocketPathCapacityIncludesTerminator proves the exact maximum accepted byte length and its adjacent rejected value for the current Unix platform.
func TestSocketPathCapacityIncludesTerminator(t *testing.T) {
	capacity := socketPathCapacity()
	if capacity < 2 {
		t.Fatalf("unsupported socket path capacity %d", capacity)
	}
	if socketPathTooLong(strings.Repeat("s", capacity-1)) {
		t.Fatalf("path of %d bytes plus terminator was rejected at capacity %d", capacity-1, capacity)
	}
	if !socketPathTooLong(strings.Repeat("s", capacity)) {
		t.Fatalf("path of %d bytes plus terminator was accepted at capacity %d", capacity, capacity)
	}
}

// TestStartRejectsOverlongSocketPathBeforeStateCreation proves an over-limit path returns its dedicated code without creating the state directory or any fixture files.
func TestStartRejectsOverlongSocketPathBeforeStateCreation(t *testing.T) {
	root := shortTestDir(t)
	stateDir := filepath.Join(root, "state")
	socketPath := filepath.Join(root, strings.Repeat("s", socketPathCapacity()))
	server, err := Start(Config{StateDir: stateDir, SocketPath: socketPath})
	if server != nil {
		if closeErr := server.Close(); closeErr != nil {
			t.Fatalf("close unexpectedly started service: %v", closeErr)
		}
	}
	if ErrorCode(err) != "socket_path_too_long" {
		t.Fatalf("overlong socket path code = %q, want socket_path_too_long", ErrorCode(err))
	}
	if _, err := os.Lstat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory after path refusal = %v, want absent", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("fixture entries after path refusal = %v, %v; want none", entries, err)
	}
}

// TestStartRejectsSymlinkedAncestorsBeforeStateCreation proves both state-directory and custom socket-parent symlinks are refused without creating database, directory, or socket entries.
func TestStartRejectsSymlinkedAncestorsBeforeStateCreation(t *testing.T) {
	root := shortTestDir(t)
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatalf("create real test directory: %v", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatalf("create symlink fixture: %v", err)
	}
	for _, test := range []struct {
		name, stateDir, socketPath string
	}{
		{name: "state directory ancestor", stateDir: filepath.Join(alias, "state"), socketPath: filepath.Join(real, "service.sock")},
		{name: "socket parent ancestor", stateDir: filepath.Join(real, "state"), socketPath: filepath.Join(alias, "service.sock")},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := Start(Config{StateDir: test.stateDir, SocketPath: test.socketPath})
			if server != nil {
				if closeErr := server.Close(); closeErr != nil {
					t.Fatalf("close unexpectedly started service: %v", closeErr)
				}
			}
			if ErrorCode(err) != "unsafe_state_path" {
				t.Fatalf("symlinked path code = %q, want unsafe_state_path", ErrorCode(err))
			}
			entries, err := os.ReadDir(real)
			if err != nil || len(entries) != 0 {
				t.Fatalf("real directory entries after refusal = %v, %v; want none", entries, err)
			}
		})
	}
}

// TestDefaultSocketPathFitsRealisticHomes proves representative macOS/Linux account homes and the current account path fit the platform socket capacity without exposing a home path.
func TestDefaultSocketPathFitsRealisticHomes(t *testing.T) {
	for _, home := range []string{"/Users/example", "/home/example"} {
		if socketPathTooLong(defaultSocketPath(home)) {
			t.Fatalf("representative home socket path exceeds %d bytes including terminator", socketPathCapacity())
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("service defaults refuse root")
	}
	path, err := DefaultSocketPath()
	if err != nil {
		t.Fatalf("resolve current account socket path: %v", err)
	}
	if socketPathTooLong(path) {
		t.Fatalf("current account socket path exceeds %d bytes including terminator", socketPathCapacity())
	}
}

// TestDefaultStateDirPrefersCuratorAndFallsBackByMigrationOrder covers fresh, legacy-only, and mixed state directories.
func TestDefaultStateDirPrefersCuratorAndFallsBackByMigrationOrder(t *testing.T) {
	t.Run("fresh home", func(t *testing.T) {
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, ".curator", "lease")
		if got := defaultStateDir(home); got != want {
			t.Fatalf("state dir=%q want %q", got, want)
		}
		if err := checkDirectoryComponents(want, true); err != nil {
			t.Fatalf("checkDirectoryComponents(%q): %v", want, err)
		}
		if err := ensureStateDir(want, uint32(os.Geteuid())); err != nil {
			t.Fatalf("ensureStateDir(%q): %v", want, err)
		}
		info, err := os.Lstat(want)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("fresh curator lease state dir stat=%v err=%v", info, err)
		}
	})
	t.Run("swarma only", func(t *testing.T) {
		home := t.TempDir()
		want := filepath.Join(home, ".swarma-lease")
		if err := os.Mkdir(want, 0700); err != nil {
			t.Fatal(err)
		}
		if got := defaultStateDir(home); got != want {
			t.Fatalf("state dir=%q want %q", got, want)
		}
	})
	for _, withSwarma := range []bool{false, true} {
		t.Run(map[bool]string{false: "archon only", true: "archon and swarma"}[withSwarma], func(t *testing.T) {
			home := t.TempDir()
			want := filepath.Join(home, ".archon-lease")
			if err := os.Mkdir(want, 0700); err != nil {
				t.Fatal(err)
			}
			if withSwarma {
				if err := os.Mkdir(filepath.Join(home, ".swarma-lease"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if got := defaultStateDir(home); got != want {
				t.Fatalf("state dir=%q want %q", got, want)
			}
		})
	}
	t.Run("haligward alongside legacy and empty curator dir", func(t *testing.T) {
		home := t.TempDir()
		want := filepath.Join(home, ".haligward-lease")
		for _, name := range []string{".curator", ".haligward-lease", ".archon-lease", ".swarma-lease"} {
			if err := os.Mkdir(filepath.Join(home, name), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if got := defaultStateDir(home); got != want {
			t.Fatalf("state dir=%q want %q", got, want)
		}
	})
	t.Run("curator alongside legacy", func(t *testing.T) {
		home := t.TempDir()
		want := filepath.Join(home, ".curator", "lease")
		for _, name := range []string{".haligward-lease", ".archon-lease", ".swarma-lease"} {
			if err := os.Mkdir(filepath.Join(home, name), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(want, 0700); err != nil {
			t.Fatal(err)
		}
		if got := defaultStateDir(home); got != want {
			t.Fatalf("state dir=%q want %q", got, want)
		}
	})
	t.Run("symlinked curator dir fails closed", func(t *testing.T) {
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(home, "target")
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, ".curator")); err != nil {
			t.Fatal(err)
		}
		if err := checkDirectoryComponents(filepath.Join(home, ".curator", "lease"), true); err == nil {
			t.Fatalf("expected symlinked .curator to be rejected")
		}
	})
	t.Run("pre-existing writable curator parent fails closed", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o775, 0o777} {
			home := shortTestDir(t)
			curatorDir := filepath.Join(home, ".curator")
			if err := os.Mkdir(curatorDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(curatorDir, mode); err != nil {
				t.Fatal(err)
			}
			stateDir := filepath.Join(curatorDir, "lease")
			if err := checkDirectoryComponents(stateDir, true); ErrorCode(err) != "permissions_invalid" {
				t.Fatalf("mode %04o checkDirectoryComponents code=%q want permissions_invalid", mode, ErrorCode(err))
			}
			if err := ensureStateDir(stateDir, uint32(os.Geteuid())); ErrorCode(err) != "permissions_invalid" {
				t.Fatalf("mode %04o ensureStateDir code=%q want permissions_invalid", mode, ErrorCode(err))
			}
			if err := ValidateInstallStateDir(stateDir, uint32(os.Geteuid())); ErrorCode(err) != "permissions_invalid" {
				t.Fatalf("mode %04o ValidateInstallStateDir code=%q want permissions_invalid", mode, ErrorCode(err))
			}
		}
	})
	t.Run("state dir env override precedence", func(t *testing.T) {
		for _, k := range []string{"CURATOR_LEASE_STATE_DIR", "HALIGWARD_LEASE_STATE_DIR", "ARCHON_LEASE_STATE_DIR", "SWARMA_LEASE_STATE_DIR"} {
			t.Setenv(k, "")
		}
		override := filepath.Join(shortTestDir(t), "env-state")
		legacy := filepath.Join(shortTestDir(t), "legacy-env")
		t.Setenv("HALIGWARD_LEASE_STATE_DIR", legacy)
		got, err := ResolveStateDir("", "")
		if err != nil || got != legacy {
			t.Fatalf("ResolveStateDir legacy env=%q err=%v want %q", got, err, legacy)
		}
		t.Setenv("CURATOR_LEASE_STATE_DIR", override)
		got, err = ResolveStateDir("", "")
		if err != nil || got != override {
			t.Fatalf("ResolveStateDir curator env=%q err=%v want %q", got, err, override)
		}
		sock, err := DefaultSocketPath()
		if err != nil || sock != filepath.Join(override, "service.sock") {
			t.Fatalf("DefaultSocketPath=%q err=%v want %q", sock, err, filepath.Join(override, "service.sock"))
		}
	})
}
