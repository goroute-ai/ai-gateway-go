package runtimecfg

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestConfigureMemoryLimit_RespectsEnv(t *testing.T) {
	t.Parallel()

	called := false
	res := configureMemoryLimit(85, memLimitEnv{
		goos:     "linux",
		readFile: func(string) ([]byte, error) { t.Fatal("must not read cgroup when GOMEMLIMIT is set"); return nil, nil },
		getenv:   func(k string) string { return "off" },
		setMemoryLimit: func(v int64) int64 {
			if v != -1 {
				t.Fatalf("expected query-only SetMemoryLimit(-1), got %d", v)
			}
			called = true
			return math.MaxInt64
		},
	})
	if !called {
		t.Fatal("expected SetMemoryLimit(-1) to query current limit")
	}
	if res.Source != "env" || res.LimitBytes != math.MaxInt64 || res.CgroupBytes != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestConfigureMemoryLimit_NonLinuxUnbounded(t *testing.T) {
	t.Parallel()

	res := configureMemoryLimit(85, memLimitEnv{
		goos:           "darwin",
		readFile:       func(string) ([]byte, error) { t.Fatal("must not read cgroup on darwin"); return nil, nil },
		getenv:         func(string) string { return "" },
		setMemoryLimit: func(int64) int64 { t.Fatal("must not mutate memory limit when unbounded"); return 0 },
	})
	if res.Source != "unbounded" || res.LimitBytes != math.MaxInt64 || res.CgroupBytes != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestConfigureMemoryLimit_CgroupV2AncestorTightest(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	proc := filepath.Join(root, "proc_cgroup")
	v2 := filepath.Join(root, "cgroup2")
	writeFile(t, proc, "0::/kubepods.slice/pod-1/container-1\n")
	writeFile(t, filepath.Join(v2, "memory.max"), "max\n")
	writeFile(t, filepath.Join(v2, "kubepods.slice", "memory.max"), "536870912\n") // 512 MiB (tighter ancestor)
	writeFile(t, filepath.Join(v2, "kubepods.slice", "pod-1", "memory.max"), "1073741824\n")
	writeFile(t, filepath.Join(v2, "kubepods.slice", "pod-1", "container-1", "memory.max"), "max\n")

	var applied int64
	res := configureMemoryLimit(85, memLimitEnv{
		goos:           "linux",
		procCgroupPath: proc,
		cgroupV2Mount:  v2,
		cgroupV1Mount:  filepath.Join(root, "cgroup1"),
		readFile:       os.ReadFile,
		getenv:         func(string) string { return "" },
		setMemoryLimit: func(v int64) int64 { applied = v; return v },
	})

	const wantCgroup int64 = 536870912
	const wantSoft int64 = (wantCgroup * 85) / 100
	if res.Source != "cgroup-v2" || res.CgroupBytes != wantCgroup || res.LimitBytes != wantSoft || applied != wantSoft || res.RatioPercent != 85 {
		t.Fatalf("unexpected result: %+v (applied=%d)", res, applied)
	}
}

func TestConfigureMemoryLimit_CgroupV1FallbackAndSentinelFiltering(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	proc := filepath.Join(root, "proc_cgroup")
	v2 := filepath.Join(root, "cgroup2")
	v1 := filepath.Join(root, "cgroup1")
	writeFile(t, proc, "0::/app\n4:cpu,memory:/kubepods/pod-1/container-1\n")
	writeFile(t, filepath.Join(v2, "memory.max"), "max\n")
	writeFile(t, filepath.Join(v2, "app", "memory.max"), "max\n")
	writeFile(t, filepath.Join(v1, "memory.limit_in_bytes"), "9223372036854771712\n") // unlimited sentinel
	writeFile(t, filepath.Join(v1, "kubepods", "memory.limit_in_bytes"), "268435456\n")
	writeFile(t, filepath.Join(v1, "kubepods", "pod-1", "memory.limit_in_bytes"), "134217728\n") // 128 MiB
	writeFile(t, filepath.Join(v1, "kubepods", "pod-1", "container-1", "memory.limit_in_bytes"), "9223372036854771712\n")

	var applied int64
	res := configureMemoryLimit(85, memLimitEnv{
		goos:           "linux",
		procCgroupPath: proc,
		cgroupV2Mount:  v2,
		cgroupV1Mount:  v1,
		readFile:       os.ReadFile,
		getenv:         func(string) string { return "" },
		setMemoryLimit: func(v int64) int64 { applied = v; return v },
	})

	const wantCgroup int64 = 134217728
	const wantSoft int64 = (wantCgroup * 85) / 100
	if res.Source != "cgroup-v1" || res.CgroupBytes != wantCgroup || res.LimitBytes != wantSoft || applied != wantSoft {
		t.Fatalf("unexpected result: %+v (applied=%d)", res, applied)
	}
}

func TestConfigureMemoryLimit_UnboundedAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("missing proc cgroup reports unbounded", func(t *testing.T) {
		res := configureMemoryLimit(85, memLimitEnv{
			goos:           "linux",
			procCgroupPath: filepath.Join(t.TempDir(), "missing"),
			readFile:       os.ReadFile,
			getenv:         func(string) string { return "" },
			setMemoryLimit: func(int64) int64 { t.Fatal("must not call SetMemoryLimit"); return 0 },
		})
		if res.Source != "unbounded" || res.LimitBytes != math.MaxInt64 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("floor of 32 MiB and invalid ratio defaults to 85", func(t *testing.T) {
		root := t.TempDir()
		proc := filepath.Join(root, "proc_cgroup")
		v2 := filepath.Join(root, "cgroup2")
		writeFile(t, proc, "0::/\n")
		writeFile(t, filepath.Join(v2, "memory.max"), "20971520\n") // 20 MiB

		var applied int64
		res := configureMemoryLimit(0, memLimitEnv{
			goos:           "linux",
			procCgroupPath: proc,
			cgroupV2Mount:  v2,
			readFile:       os.ReadFile,
			getenv:         func(string) string { return "" },
			setMemoryLimit: func(v int64) int64 { applied = v; return v },
		})
		if res.LimitBytes != minSoftMemoryLimitBytes || applied != minSoftMemoryLimitBytes || res.RatioPercent != DefaultMemLimitRatioPercent {
			t.Fatalf("unexpected result: %+v (applied=%d)", res, applied)
		}
	})

	t.Run("ignores non-memory controller matching substring and sanitizes dotdot", func(t *testing.T) {
		root := t.TempDir()
		proc := filepath.Join(root, "proc_cgroup")
		v1 := filepath.Join(root, "cgroup1")
		writeFile(t, proc, "2:memory_custom:/bad\n")
		writeFile(t, filepath.Join(v1, "bad", "memory.limit_in_bytes"), "67108864\n")
		writeFile(t, filepath.Join(v1, "memory.limit_in_bytes"), "67108864\n")
		res := configureMemoryLimit(85, memLimitEnv{
			goos:           "linux",
			procCgroupPath: proc,
			cgroupV1Mount:  v1,
			readFile:       os.ReadFile,
			getenv:         func(string) string { return "" },
			setMemoryLimit: func(int64) int64 { t.Fatal("must not call SetMemoryLimit"); return 0 },
		})
		if res.Source != "unbounded" {
			t.Fatalf("expected unbounded for non-memory controller, got %+v", res)
		}

		// Relative path traversal stays confined inside mount.
		outside := filepath.Join(root, "memory.max")
		writeFile(t, outside, "67108864\n")
		v2 := filepath.Join(root, "sub", "cgroup2")
		writeFile(t, filepath.Join(v2, "memory.max"), "max\n")
		if got, ok := walkCgroupAncestors(v2, "../../..", "memory.max", os.ReadFile); ok || got != 0 {
			t.Fatalf("expected traversal outside mount to be blocked, got (%d, %v)", got, ok)
		}
	})

	t.Run("exact scaling avoids overflow near 1<<60", func(t *testing.T) {
		const nearLimit int64 = (1 << 60) - 1
		got := scaleLimitBytes(nearLimit, 85)
		// (2^60 - 1) = 1152921504606846975; floor(* 85 / 100) = 979983278915819928.
		const want int64 = 979983278915819928
		if got != want {
			t.Fatalf("scaleLimitBytes(%d, 85) = %d, want %d", nearLimit, got, want)
		}
	})
}
