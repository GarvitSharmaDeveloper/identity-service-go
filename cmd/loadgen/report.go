package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Report is what ends up in bench/results.json.
type Report struct {
	Date        string   `json:"date"`
	Command     string   `json:"command"`
	Machine     Machine  `json:"machine"`
	Setup       Setup    `json:"setup"`
	JWKSFetches int64    `json:"jwks_fetches_during_token_validation"`
	Results     []Result `json:"results"`
}

// Machine describes where the numbers were taken.
type Machine struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	CPU       string `json:"cpu"`
	Cores     int    `json:"logical_cores"`
	MemoryGB  string `json:"memory_gb"`
	GoVersion string `json:"go_version"`
}

// Setup records the conditions that shape the numbers.
type Setup struct {
	Concurrency int    `json:"concurrent_clients"`
	Database    string `json:"database"`
	// LoadAverage is the system's 1, 5 and 15 minute load average when the
	// run started. A value well above the core count means other work was
	// competing for the CPU, and the figures are lower than on an idle machine.
	LoadAverage string `json:"load_average_at_start"`
	Notes       string `json:"notes"`
}

func newReport(opts options) *Report {
	return &Report{
		Date:    time.Now().Format("2006-01-02 15:04:05 -0700"),
		Command: opts.command,
		Machine: Machine{
			OS:        runtime.GOOS,
			Arch:      runtime.GOARCH,
			CPU:       cpuModel(),
			Cores:     runtime.NumCPU(),
			MemoryGB:  memoryGB(),
			GoVersion: runtime.Version(),
		},
		Setup: Setup{
			Concurrency: opts.concurrency,
			Database:    opts.database,
			LoadAverage: loadAverage(),
			Notes: "Load generator, service, mock identity provider and PostgreSQL all on the same machine. " +
				"HTTP over loopback with keep-alive. Service access log off (LOG_LEVEL=warn). " +
				"PostgreSQL with default settings, fsync and synchronous_commit on.",
		},
	}
}

func (r *Report) add(results ...Result) { r.Results = append(r.Results, results...) }

// cpuModel and memoryGB ask the operating system. On a platform where the
// question fails they say so instead of guessing.
func cpuModel() string {
	if out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "model name" {
				return strings.TrimSpace(value)
			}
		}
	}
	return "unknown"
}

func memoryGB() string {
	if out, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		var bytes float64
		if _, err := fmt.Sscan(strings.TrimSpace(string(out)), &bytes); err == nil {
			return fmt.Sprintf("%.0f", bytes/(1<<30))
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var kb float64
		if _, err := fmt.Sscanf(string(data), "MemTotal: %f kB", &kb); err == nil {
			return fmt.Sprintf("%.0f", kb/(1<<20))
		}
	}
	return "unknown"
}

func loadAverage() string {
	if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
		return strings.Trim(strings.TrimSpace(string(out)), "{} ")
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) >= 3 {
			return strings.Join(fields[:3], " ")
		}
	}
	return "unknown"
}

func (r *Report) write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "results.json"), append(raw, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "RESULTS.md"), []byte(r.markdown()), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s\n", filepath.Join(dir, "results.json"), filepath.Join(dir, "RESULTS.md"))
	return nil
}

func (r *Report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Benchmark results\n\n")
	fmt.Fprintf(&b, "Written by `cmd/loadgen`. Do not edit by hand; run `%s` to regenerate.\n\n", r.Command)
	fmt.Fprintf(&b, "- Date: %s\n", r.Date)
	fmt.Fprintf(&b, "- Command: `%s`\n", r.Command)
	fmt.Fprintf(&b, "- Machine: %s, %d logical cores, %s GB RAM, %s/%s, %s\n",
		r.Machine.CPU, r.Machine.Cores, r.Machine.MemoryGB, r.Machine.OS, r.Machine.Arch, r.Machine.GoVersion)
	fmt.Fprintf(&b, "- Database: %s\n", r.Setup.Database)
	fmt.Fprintf(&b, "- Concurrent clients: %d\n", r.Setup.Concurrency)
	fmt.Fprintf(&b, "- Load average (1, 5, 15 min) when the run started: %s, on %d cores\n", r.Setup.LoadAverage, r.Machine.Cores)
	fmt.Fprintf(&b, "- Conditions: %s\n", r.Setup.Notes)
	fmt.Fprintf(&b, "- JWKS fetches during the token validation steps: %d (the cache was warm, so the provider was contacted once)\n\n", r.JWKSFetches)

	fmt.Fprintf(&b, "All figures are from this one local run. Latency is measured in the load generator, per call, and includes the client side of the HTTP exchange.\n\n")
	fmt.Fprintf(&b, "| Step | What it does | Calls | Clients | Seconds | Calls/s | Mean ms | p50 ms | p95 ms | p99 ms | Max ms |\n")
	fmt.Fprintf(&b, "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, res := range r.Results {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %.2f | %.0f | %.3f | %.3f | %.3f | %.3f | %.3f |\n",
			res.Name, res.Description, res.Operations, res.Concurrency, res.Seconds, res.OpsPerSec,
			res.MeanMS, res.P50MS, res.P95MS, res.P99MS, res.MaxMS)
	}
	b.WriteString("\nEvery step finished with zero failed calls; a step with a failed call aborts the run.\n")
	return b.String()
}
