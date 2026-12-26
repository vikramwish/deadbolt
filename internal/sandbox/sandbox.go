package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Options configures a kernel- or hypervisor-enforced sandbox execution.
type Options struct {
	Backend      string   // auto, seatbelt, bwrap, docker, podman, vm
	RepoRoot     string   // workspace directory mounted read-write (protected subpaths locked read-only)
	DeadboltHome string   // detached vault/keyring/ledger path (denied/unmounted inside sandbox)
	HomeDir      string   // user home directory (secrets denied/masked inside sandbox)
	TempDir      string   // writable scratch directory inside Seatbelt (optional)
	AllowNetwork bool     // when false, blocks all outbound network at kernel/namespace level
	ProxyAddr    string   // optional 127.0.0.1:PORT for Seatbelt proxy-only egress
	MemoryMB     int      // container/VM memory limit (default 2048)
	PIDsLimit    int      // container PID limit (default 256)
	Image        string   // container image (default alpine:3.21)
	Command      []string // command + arguments executed inside the sandbox
	DryRun       bool
}

// Plan describes the concrete kernel-enforced invocation generated for Options.
type Plan struct {
	Backend        string   `json:"backend"`
	Available      bool     `json:"available"`
	Executable     string   `json:"executable,omitempty"`
	Args           []string `json:"args,omitempty"`
	Profile        string   `json:"profile,omitempty"`
	ProtectedRead  []string `json:"protected_read"`
	ProtectedWrite []string `json:"protected_write"`
	AllowNetwork   bool     `json:"allow_network"`
	ProxyOnlyAddr  string   `json:"proxy_only_addr,omitempty"`
	Warnings       []string `json:"warnings"`
}

// DetectBackend chooses the strongest locally available isolation backend.
func DetectBackend() string {
	switch runtime.GOOS {
	case "darwin":
		if _, err := exec.LookPath("sandbox-exec"); err == nil {
			return "seatbelt"
		}
	case "linux":
		if _, err := exec.LookPath("bwrap"); err == nil {
			return "bwrap"
		}
	}
	for _, c := range []string{"podman", "docker"} {
		if _, err := exec.LookPath(c); err == nil {
			return c
		}
	}
	for _, v := range []string{"limactl", "tart", "qemu-system-aarch64", "qemu-system-x86_64"} {
		if _, err := exec.LookPath(v); err == nil {
			return "vm"
		}
	}
	return ""
}

// BuildPlan constructs an auditable sandbox Plan without executing the command.
func BuildPlan(opts Options) (Plan, error) {
	if len(opts.Command) == 0 {
		return Plan{}, errors.New("sandbox command must not be empty")
	}
	if opts.RepoRoot == "" {
		return Plan{}, errors.New("repo root must not be empty")
	}
	absRepo, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return Plan{}, err
	}
	opts.RepoRoot = absRepo
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}
	if opts.TempDir == "" {
		opts.TempDir = os.TempDir()
	}
	if opts.MemoryMB <= 0 {
		opts.MemoryMB = 2048
	}
	if opts.PIDsLimit <= 0 {
		opts.PIDsLimit = 256
	}
	if opts.Image == "" {
		opts.Image = "alpine:3.21"
	}

	backend := strings.ToLower(strings.TrimSpace(opts.Backend))
	if backend == "" || backend == "auto" {
		backend = DetectBackend()
		if backend == "" {
			return Plan{}, errors.New("no supported kernel sandbox backend found (install bwrap, podman, docker, or run on macOS with sandbox-exec)")
		}
	}

	protRead := secretReadPaths(opts.HomeDir, opts.DeadboltHome)
	protWrite := protectedWritePaths(opts.RepoRoot, opts.HomeDir, opts.DeadboltHome)

	switch backend {
	case "seatbelt":
		return buildSeatbeltPlan(opts, protRead, protWrite)
	case "bwrap":
		return buildBwrapPlan(opts, protRead, protWrite)
	case "docker", "podman":
		return buildContainerPlan(backend, opts, protRead, protWrite)
	case "vm":
		return buildVMPlan(opts, protRead, protWrite)
	default:
		return Plan{}, fmt.Errorf("unknown sandbox backend %q (expected auto, seatbelt, bwrap, docker, podman, or vm)", backend)
	}
}

func secretReadPaths(homeDir, deadboltHome string) []string {
	var paths []string
	if homeDir != "" {
		for _, rel := range []string{".ssh", ".aws", ".gnupg", ".config/gh", ".netrc", ".npmrc"} {
			paths = append(paths, filepath.Join(homeDir, rel))
		}
	}
	if deadboltHome != "" {
		paths = append(paths, filepath.Join(deadboltHome, "keys"))
	}
	return paths
}

func protectedWritePaths(repoRoot, homeDir, deadboltHome string) []string {
	paths := []string{
		filepath.Join(repoRoot, "deadbolt.json"),
		filepath.Join(repoRoot, ".git", "hooks"),
		filepath.Join(repoRoot, ".git", "config"),
		filepath.Join(repoRoot, ".agent"),
		filepath.Join(repoRoot, ".claude"),
	}
	if deadboltHome != "" {
		paths = append(paths, deadboltHome)
	}
	if homeDir != "" {
		paths = append(paths,
			filepath.Join(homeDir, ".agent"),
			filepath.Join(homeDir, ".claude"),
		)
	}
	return paths
}

func expandCanonicalPaths(p string) []string {
	if p == "" {
		return nil
	}
	clean := filepath.Clean(p)
	seen := map[string]bool{clean: true}
	out := []string{clean}

	// Resolve symlinks on the path itself (or nearest existing parent) so macOS
	// /tmp <-> /private/tmp and /var <-> /private/var never bypass SBPL rules.
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		if !seen[resolved] {
			seen[resolved] = true
			out = append(out, resolved)
		}
		return out
	}
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	for parent != clean {
		if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
			joined := filepath.Join(resolvedParent, base)
			if !seen[joined] {
				out = append(out, joined)
			}
			break
		}
		base = filepath.Join(filepath.Base(parent), base)
		clean = parent
		parent = filepath.Dir(parent)
	}
	return out
}

func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func buildSeatbeltPlan(opts Options, protRead, protWrite []string) (Plan, error) {
	exe, err := exec.LookPath("sandbox-exec")
	avail := err == nil

	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	sb.WriteString("(deny default)\n")
	// Minimal process/runtime privileges required for shells, git, python, node, and go.
	// Keep (target self) on its own rule so it does not restrict process-exec*.
	sb.WriteString("(allow process-exec* process-fork process-info*)\n")
	sb.WriteString("(allow signal (target self))\n")
	sb.WriteString("(allow sysctl-read mach-lookup ipc-posix-shm*)\n")
	sb.WriteString("(allow file-read* file-map-executable)\n")
	sb.WriteString("(allow file-write-data (literal \"/dev/null\") (literal \"/dev/stdout\") (literal \"/dev/stderr\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))\n")
	sb.WriteString("(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/null\"))\n")

	// Allow writes ONLY inside RepoRoot and TempDir (canonicalized).
	for _, root := range []string{opts.RepoRoot, opts.TempDir} {
		for _, p := range expandCanonicalPaths(root) {
			sb.WriteString(fmt.Sprintf("(allow file-write* (subpath %s))\n", sbplQuote(p)))
		}
	}

	// Explicit denies placed AFTER allows (SBPL last-matching-rule wins).
	for _, p := range protRead {
		for _, cp := range expandCanonicalPaths(p) {
			sb.WriteString(fmt.Sprintf("(deny file-read* (subpath %s) (literal %s))\n", sbplQuote(cp), sbplQuote(cp)))
		}
	}
	for _, p := range protWrite {
		for _, cp := range expandCanonicalPaths(p) {
			sb.WriteString(fmt.Sprintf("(deny file-write* (subpath %s) (literal %s))\n", sbplQuote(cp), sbplQuote(cp)))
		}
	}

	if opts.ProxyAddr != "" {
		host, portStr, herr := net.SplitHostPort(opts.ProxyAddr)
		if herr != nil {
			return Plan{}, fmt.Errorf("invalid proxy address %q: %w", opts.ProxyAddr, herr)
		}
		if host != "127.0.0.1" && host != "localhost" {
			return Plan{}, fmt.Errorf("proxy address must be loopback (127.0.0.1 or localhost), got %q", host)
		}
		if _, perr := strconv.Atoi(portStr); perr != nil {
			return Plan{}, fmt.Errorf("invalid proxy port %q: %w", portStr, perr)
		}
		sb.WriteString("(deny network*)\n")
		// XNU SBPL requires "localhost" (or "*") in (remote ip ...); "127.0.0.1" is rejected by sandbox-exec.
		sb.WriteString(fmt.Sprintf("(allow network-outbound (remote ip %s))\n", sbplQuote("localhost:"+portStr)))
	} else if !opts.AllowNetwork {
		sb.WriteString("(deny network*)\n")
	} else {
		sb.WriteString("(allow network*)\n")
	}

	profile := sb.String()
	args := append([]string{"-p", profile}, opts.Command...)
	return Plan{
		Backend:        "seatbelt",
		Available:      avail,
		Executable:     exe,
		Args:           args,
		Profile:        profile,
		ProtectedRead:  protRead,
		ProtectedWrite: protWrite,
		AllowNetwork:   opts.AllowNetwork,
		ProxyOnlyAddr:  opts.ProxyAddr,
		Warnings: []string{
			"macOS Seatbelt enforces kernel MAC against non-root processes and raw syscalls bypassing hooks; it cannot stop host root (uid 0) or kernel exploits.",
			"Closed-source remote vendor servers remain opaque; keep --allow-network=false or use --proxy-allow for egress visibility.",
		},
	}, nil
}

func buildBwrapPlan(opts Options, protRead, protWrite []string) (Plan, error) {
	exe, err := exec.LookPath("bwrap")
	avail := err == nil

	args := []string{
		"--unshare-all",
		"--die-with-parent",
		"--new-session",
		"--cap-drop", "ALL",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	}
	if !opts.AllowNetwork {
		args = append(args, "--unshare-net")
	}
	for _, sysDir := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/alternatives"} {
		if _, serr := os.Stat(sysDir); serr == nil {
			args = append(args, "--ro-bind", sysDir, sysDir)
		}
	}
	if opts.AllowNetwork {
		for _, netFile := range []string{"/etc/resolv.conf", "/etc/ssl", "/etc/ca-certificates"} {
			if _, serr := os.Stat(netFile); serr == nil {
				args = append(args, "--ro-bind", netFile, netFile)
			}
		}
	}
	// Mask HOME with empty tmpfs so ~/.ssh, ~/.aws, ~/.gnupg, and $DEADBOLT_HOME vanish.
	if opts.HomeDir != "" {
		args = append(args, "--tmpfs", opts.HomeDir)
	}
	args = append(args, "--bind", opts.RepoRoot, opts.RepoRoot)
	// Lock protected repo files/dirs read-only inside mount namespace.
	for _, rel := range []string{"deadbolt.json", ".git/hooks", ".git/config", ".agent", ".claude"} {
		p := filepath.Join(opts.RepoRoot, rel)
		if _, serr := os.Stat(p); serr == nil {
			args = append(args, "--ro-bind", p, p)
		}
	}
	args = append(args, "--chdir", opts.RepoRoot, "--")
	args = append(args, opts.Command...)

	return Plan{
		Backend:        "bwrap",
		Available:      avail,
		Executable:     exe,
		Args:           args,
		ProtectedRead:  protRead,
		ProtectedWrite: protWrite,
		AllowNetwork:   opts.AllowNetwork,
		Warnings: []string{
			"bubblewrap enforces Linux user/mount/net/PID namespaces and drops all capabilities; it shares the host kernel so root or kernel CVEs remain out of scope.",
		},
	}, nil
}

func buildContainerPlan(backend string, opts Options, protRead, protWrite []string) (Plan, error) {
	exe, err := exec.LookPath(backend)
	avail := err == nil

	args := []string{
		"run", "--rm",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(opts.PIDsLimit),
		"--memory", fmt.Sprintf("%dm", opts.MemoryMB),
		"--workdir", "/workspace",
		"-v", opts.RepoRoot + ":/workspace:rw",
	}
	if !opts.AllowNetwork {
		args = append(args, "--network", "none")
	}
	if runtime.GOOS != "windows" {
		args = append(args, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	}
	// Overlay protected repo subpaths as read-only; $DEADBOLT_HOME and ~/.ssh are never mounted.
	for _, rel := range []string{"deadbolt.json", ".git/hooks", ".git/config", ".agent", ".claude"} {
		p := filepath.Join(opts.RepoRoot, rel)
		if _, serr := os.Stat(p); serr == nil {
			args = append(args, "-v", p+":/workspace/"+rel+":ro")
		}
	}
	args = append(args, opts.Image)
	args = append(args, opts.Command...)

	return Plan{
		Backend:        backend,
		Available:      avail,
		Executable:     exe,
		Args:           args,
		ProtectedRead:  protRead,
		ProtectedWrite: protWrite,
		AllowNetwork:   opts.AllowNetwork,
		Warnings: []string{
			backend + " container shares the host kernel (never mounts $DEADBOLT_HOME, ~/.ssh, or ~/.aws); use a separate VM for stronger kernel isolation.",
		},
	}, nil
}

func buildVMPlan(opts Options, protRead, protWrite []string) (Plan, error) {
	var found string
	for _, v := range []string{"limactl", "tart", "qemu-system-aarch64", "qemu-system-x86_64"} {
		if p, err := exec.LookPath(v); err == nil {
			found = p
			break
		}
	}
	spec := map[string]any{
		"kind":               "deadbolt-ephemeral-vm-spec/v1",
		"memory_mb":          opts.MemoryMB,
		"network_enabled":    opts.AllowNetwork,
		"host_vault_mounted": false,
		"host_secrets_mount": false,
		"mounts": []map[string]any{
			{"host": opts.RepoRoot, "guest": "/workspace", "writable": true},
			{"host": filepath.Join(opts.RepoRoot, "deadbolt.json"), "guest": "/workspace/deadbolt.json", "writable": false},
			{"host": filepath.Join(opts.RepoRoot, ".git", "hooks"), "guest": "/workspace/.git/hooks", "writable": false},
		},
		"command": opts.Command,
	}
	raw, _ := json.MarshalIndent(spec, "", "  ")
	return Plan{
		Backend:        "vm",
		Available:      found != "",
		Executable:     found,
		Profile:        string(raw),
		ProtectedRead:  protRead,
		ProtectedWrite: protWrite,
		AllowNetwork:   opts.AllowNetwork,
		Warnings: []string{
			"VM backend outputs a hardened ephemeral VM spec (zero $DEADBOLT_HOME or secret mounts). Automated boot requires configuring a local Lima/Tart/QEMU guest image; it is never faked.",
			"Hardware virtualization isolates guest root from the host OS, though physical host root/hypervisor compromise and remote closed-source servers remain outside local control.",
		},
	}, nil
}

// Run executes plan attached to stdio, returning the child process exit code.
func Run(plan Plan) (int, error) {
	return RunWithEnv(plan, nil)
}

// RunWithEnv executes plan with additional environment variables (for example
// HTTP_PROXY/HTTPS_PROXY pointing at the loopback egress audit proxy).
func RunWithEnv(plan Plan, extraEnv []string) (int, error) {
	if plan.Backend == "vm" {
		return 1, errors.New("vm backend emits a hardened spec (--dry-run); automated guest-image boot is not pre-provisioned")
	}
	if !plan.Available || plan.Executable == "" {
		return 1, fmt.Errorf("sandbox backend %q is not installed on this host", plan.Backend)
	}
	cmd := exec.Command(plan.Executable, plan.Args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}
