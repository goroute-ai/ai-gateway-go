package runtimecfg

import (
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	// DefaultMemLimitRatioPercent is the default percentage of the tightest
	// detected container cgroup memory limit applied as Go's soft memory limit.
	DefaultMemLimitRatioPercent = 85

	minSoftMemoryLimitBytes int64 = 32 << 20 // 32 MiB floor for tiny containers.
	maxValidCgroupBytes     int64 = 1 << 60  // Filter cgroup v1 near-MaxInt64 unlimited sentinels.

	defaultProcSelfCgroupPath = "/proc/self/cgroup"
	defaultCgroupV2Mount      = "/sys/fs/cgroup"
	defaultCgroupV1Mount      = "/sys/fs/cgroup/memory"
)

// MemoryLimitResult reports the effective Go runtime soft memory limit chosen
// by ConfigureMemoryLimit.
type MemoryLimitResult struct {
	// Source identifies where the limit came from: "env", "cgroup-v2",
	// "cgroup-v1", or "unbounded".
	Source string
	// LimitBytes is the active debug.SetMemoryLimit value (math.MaxInt64 when unbounded).
	LimitBytes int64
	// CgroupBytes is the tightest finite cgroup memory limit detected, or 0 when
	// unbounded or overridden by GOMEMLIMIT.
	CgroupBytes int64
	// RatioPercent is the integer percentage applied to CgroupBytes when cgroup-derived.
	RatioPercent int
}

type memLimitEnv struct {
	goos           string
	procCgroupPath string
	cgroupV2Mount  string
	cgroupV1Mount  string
	readFile       func(string) ([]byte, error)
	getenv         func(string) string
	setMemoryLimit func(int64) int64
}

func defaultMemLimitEnv() memLimitEnv {
	return memLimitEnv{
		goos:           runtime.GOOS,
		procCgroupPath: defaultProcSelfCgroupPath,
		cgroupV2Mount:  defaultCgroupV2Mount,
		cgroupV1Mount:  defaultCgroupV1Mount,
		readFile:       os.ReadFile,
		getenv:         os.Getenv,
		setMemoryLimit: debug.SetMemoryLimit,
	}
}

// ConfigureMemoryLimit configures Go's soft memory limit from the tightest
// Linux cgroup v2/v1 memory limit using exact integer arithmetic. If GOMEMLIMIT
// is set in the environment (including "off"), it is respected untouched.
func ConfigureMemoryLimit(ratioPercent int) MemoryLimitResult {
	return configureMemoryLimit(ratioPercent, defaultMemLimitEnv())
}

func configureMemoryLimit(ratioPercent int, env memLimitEnv) MemoryLimitResult {
	if env.getenv("GOMEMLIMIT") != "" {
		return MemoryLimitResult{
			Source:     "env",
			LimitBytes: env.setMemoryLimit(-1),
		}
	}
	if ratioPercent <= 0 || ratioPercent > 100 {
		ratioPercent = DefaultMemLimitRatioPercent
	}
	if env.goos != "linux" {
		return MemoryLimitResult{
			Source:     "unbounded",
			LimitBytes: math.MaxInt64,
		}
	}

	cgroupBytes, source, ok := detectCgroupMemoryLimit(env)
	if !ok {
		return MemoryLimitResult{
			Source:     "unbounded",
			LimitBytes: math.MaxInt64,
		}
	}

	softLimit := scaleLimitBytes(cgroupBytes, ratioPercent)
	env.setMemoryLimit(softLimit)
	return MemoryLimitResult{
		Source:       source,
		LimitBytes:   softLimit,
		CgroupBytes:  cgroupBytes,
		RatioPercent: ratioPercent,
	}
}

// scaleLimitBytes computes floor(limitBytes * ratioPercent / 100) with exact
// integer arithmetic and no overflow for any limitBytes < (1 << 60).
func scaleLimitBytes(limitBytes int64, ratioPercent int) int64 {
	p := int64(ratioPercent)
	soft := (limitBytes/100)*p + ((limitBytes%100)*p)/100
	if soft < minSoftMemoryLimitBytes {
		return minSoftMemoryLimitBytes
	}
	return soft
}

func detectCgroupMemoryLimit(env memLimitEnv) (int64, string, bool) {
	data, err := env.readFile(env.procCgroupPath)
	if err != nil {
		return 0, "", false
	}
	v2Rel, hasV2, v1Rel, hasV1 := parseProcSelfCgroup(string(data))
	if hasV2 {
		if limit, ok := walkCgroupAncestors(env.cgroupV2Mount, v2Rel, "memory.max", env.readFile); ok {
			return limit, "cgroup-v2", true
		}
	}
	if hasV1 {
		if limit, ok := walkCgroupAncestors(env.cgroupV1Mount, v1Rel, "memory.limit_in_bytes", env.readFile); ok {
			return limit, "cgroup-v1", true
		}
	}
	return 0, "", false
}

func parseProcSelfCgroup(content string) (v2Rel string, hasV2 bool, v1Rel string, hasV1 bool) {
	for rawLine := range strings.SplitSeq(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			v2Rel = parts[2]
			hasV2 = true
			continue
		}
		if hasController(parts[1], "memory") {
			v1Rel = parts[2]
			hasV1 = true
		}
	}
	return v2Rel, hasV2, v1Rel, hasV1
}

func hasController(controllers, target string) bool {
	for tok := range strings.SplitSeq(controllers, ",") {
		if tok == target {
			return true
		}
	}
	return false
}

func walkCgroupAncestors(mount, rel, limitFile string, readFile func(string) ([]byte, error)) (int64, bool) {
	// Clean against POSIX root so ".." segments can never escape mount.
	cur := path.Clean("/" + strings.TrimSpace(rel))
	var tightest int64
	for {
		candidate := filepath.Join(mount, filepath.FromSlash(strings.TrimPrefix(cur, "/")), limitFile)
		if limit, ok := readCgroupLimitFile(candidate, readFile); ok {
			if tightest == 0 || limit < tightest {
				tightest = limit
			}
		}
		if cur == "/" {
			break
		}
		cur = path.Dir(cur)
	}
	return tightest, tightest > 0
}

func readCgroupLimitFile(filePath string, readFile func(string) ([]byte, error)) (int64, bool) {
	data, err := readFile(filePath)
	if err != nil {
		return 0, false
	}
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "max" {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || n >= maxValidCgroupBytes {
		return 0, false
	}
	return n, true
}
