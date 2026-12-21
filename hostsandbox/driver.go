// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package hostsandbox

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Config is what a composition root passes to New. Every field has a usable
// zero value except Home, which the profile needs, and Lookup, without which
// no stage can launch.
type Config struct {
	// Platform is the operating system. It is a parameter rather than a call
	// to runtime.GOOS so that every refusal can be tested on one machine.
	// Empty means CurrentPlatform.
	Platform Platform
	// Home is the operator's home directory. The whole directory is denied
	// to every stage; only the paths a StageSpec names are allowed back.
	Home string
	// Requires are executables a stage needs beyond srt and what srt needs,
	// such as the program the stage runs. Preflight resolves each one and
	// reports a missing one with its install lines, and the profile grants
	// read access to the directory each resolves to, so a program installed
	// under the home directory can still run.
	Requires []string
	// Remedies adds install rows to DefaultRemedies, or replaces them. A
	// consumer lists here how each entry in Requires is installed.
	Remedies Remedies
	// Alternative is the consumer's own text naming what to do instead of
	// this driver. It is attached to every refusal Preflight returns.
	Alternative string
	// StopGrace is how long Stop waits after SIGTERM before it sends SIGKILL
	// to the stage's process group. Zero selects DefaultStopGrace.
	StopGrace time.Duration
	// Look resolves an executable. Nil means exec.LookPath.
	Look func(string) (string, error)
	// Lookup reads one variable of the process environment; a composition
	// root passes os.LookupEnv. A stage inherits only what Environment
	// admits through it. There is no way to pass the whole environment.
	Lookup func(string) (string, bool)
	// Isolation is the mechanism a stage is confined with. IsolationAuto,
	// the zero value, picks Seatbelt on macOS in a program that called Main,
	// and srt otherwise.
	Isolation Isolation
}

// DefaultStopGrace is how long Stop waits after SIGTERM before it sends
// SIGKILL to a stage that has not exited.
const DefaultStopGrace = 10 * time.Second

// Driver is the host sandbox, under Seatbelt or srt as Config.Isolation
// picks. It holds no state between calls: everything a call needs is in the
// handle or in the files beside the stage log.
type Driver struct{ config Config }

// New composes the driver.
func New(config Config) *Driver {
	if config.Platform == "" {
		config.Platform = CurrentPlatform()
	}
	if config.Look == nil {
		config.Look = exec.LookPath
	}
	if config.StopGrace <= 0 {
		config.StopGrace = DefaultStopGrace
	}
	return &Driver{config: config}
}

// Name is the driver's canonical name. It is the same under either
// isolation, because a handle means the same under both.
func (d *Driver) Name() DriverName { return Host }

// Isolation is the mechanism this driver confines a stage with.
func (d *Driver) Isolation() Isolation {
	return d.config.Isolation.resolve(d.config.Platform, launcherInstalled.Load())
}

// dependencies returns the executables srt itself needs on a platform, by the
// name each is looked up under. macOS uses Seatbelt, which is part of the
// operating system; Linux needs bwrap, the program the bubblewrap package
// installs, and socat, a socket relay. Both need ripgrep.
func dependencies(platform Platform) []string {
	if platform == Linux {
		return []string{"bwrap", "socat", "rg"}
	}
	return []string{"rg"}
}

func (d *Driver) remedies() Remedies { return DefaultRemedies().With(d.config.Remedies) }

func (d *Driver) notReady(condition Condition, components ...string) *NotReadyError {
	err := d.remedies().NotReady(d.config.Platform, Host, condition, components...)
	err.Alternative = d.config.Alternative
	return err
}

// Preflight reports whether this machine can run the driver, and names what to
// install when it cannot. Under Seatbelt it needs sandbox-exec, which is part
// of macOS, and a program whose main called Main, since every stage starts
// from its launcher; Seatbelt on any other platform is refused. Under srt,
// Windows is refused because srt marks its Windows support as alpha, which
// is not an isolation boundary.
func (d *Driver) Preflight(context.Context) error {
	if d.Isolation() == IsolationSeatbelt {
		if d.config.Platform != Darwin {
			err := d.notReady(ConditionUnsupported, "sandbox-exec")
			err.Remediation = fmt.Sprintf("Seatbelt is part of macOS and does not run on %s. Compose the driver with Isolation: IsolationSRT.", d.config.Platform)
			return err
		}
		if _, err := os.Stat(sandboxExec); err != nil {
			return d.notReady(ConditionMissing, "sandbox-exec")
		}
		if !launcherInstalled.Load() {
			return d.noLauncher()
		}
		return d.missing(d.config.Requires)
	}
	if d.config.Platform == Windows {
		return d.notReady(ConditionUnsupported, "srt")
	}
	if _, err := d.config.Look("srt"); err != nil {
		return d.notReady(ConditionMissing, "srt")
	}
	if err := d.missing(dependencies(d.config.Platform)); err != nil {
		return err
	}
	return d.missing(d.config.Requires)
}

// missing returns the refusal for the executables in names that do not
// resolve, or nil when all of them do.
func (d *Driver) missing(names []string) error {
	var missing []string
	for _, name := range names {
		if _, err := d.config.Look(strings.TrimSpace(name)); err != nil {
			missing = append(missing, strings.TrimSpace(name))
		}
	}
	if len(missing) > 0 {
		return d.notReady(ConditionMissing, missing...)
	}
	return nil
}

// Capabilities declares the egress policies the driver enforces. There is no
// open mode under either isolation: srt is allow-only and refuses a
// wildcard, and the Seatbelt profile allows no destination but the egress
// proxy. Under Seatbelt nothing is declared until this program's main has
// called Main, because without it no launcher can run a stage and every
// stage is refused; srt declares no deny list, since it cannot admit a host
// it is not given.
// PackageManagers and MaxAttachmentBytes are left to the consumer.
func (d *Driver) Capabilities() Capabilities {
	modes := map[string]bool{NetworkNone: true, NetworkAllowlist: true}
	if d.Isolation() == IsolationSeatbelt {
		if !launcherInstalled.Load() {
			return Capabilities{NetworkModes: map[string]bool{}}
		}
		modes[NetworkDenylist] = true
	}
	return Capabilities{NetworkModes: modes}
}

// checkNetwork refuses a stage network this driver would not enforce as
// written: a deny list under srt, and what egressFor refuses.
func (d *Driver) checkNetwork(spec StageSpec) error {
	if err := checkNetwork(spec.Network); err != nil {
		return fmt.Errorf("stage %s: %w", spec.Name, err)
	}
	if spec.Network.Mode == NetworkDenylist && d.Isolation() != IsolationSeatbelt {
		return fmt.Errorf("stage %s: %w: a deny list is enforced only under Seatbelt; srt admits only the hosts it is given", spec.Name, ErrUnenforceableNetwork)
	}
	return nil
}

// Profile is the access policy Launch renders for a stage. Inside the home
// directory it grants what the StageSpec carries and the directories of the
// executables in Config.Requires, and nothing else. It is exported so that a
// consumer can assert the policy a stage would run under without launching it.
func (d *Driver) Profile(spec StageSpec) Profile {
	profile := Profile{Home: d.config.Home, Network: spec.Network}
	for _, name := range d.config.Requires {
		resolved, err := d.config.Look(strings.TrimSpace(name))
		if err != nil {
			continue
		}
		dirs := []string{filepath.Dir(resolved)}
		if real, err := filepath.EvalSymlinks(resolved); err == nil {
			dirs = append(dirs, filepath.Dir(real))
		}
		// A program's directory is granted so it can run, never the root or
		// a directory that holds the home directory: a program reached
		// through a link a stage planted would otherwise open all of it.
		for _, dir := range dirs {
			if !d.coversHome(dir) {
				profile.Reads = append(profile.Reads, dir)
			}
		}
	}
	for _, path := range spec.Paths {
		profile.Reads = append(profile.Reads, path.Host)
		if path.Access == ReadWrite {
			profile.Writes = append(profile.Writes, path.Host)
		}
	}
	profile.Denies = append(profile.Denies, spec.Denied...)
	profile.DenyWrites = append(profile.DenyWrites, spec.DeniedWrites...)
	// The log directory holds the log, the settings file and the status
	// file. A consumer may grant the log ReadOnly, which adds no allowWrite
	// entry; the directory is denied explicitly so that a writable parent
	// granted around it does not make any of the three writable.
	if spec.LogPath != "" {
		profile.DenyWrites = append(profile.DenyWrites, filepath.Dir(spec.LogPath))
	}
	return profile
}

// coversHome reports whether granting dir would grant the root or the whole
// home directory.
func (d *Driver) coversHome(dir string) bool {
	dir = filepath.Clean(dir)
	if dir == "/" || dir == "." {
		return true
	}
	home := filepath.Clean(d.config.Home)
	return d.config.Home != "" && (home == dir || strings.HasPrefix(home, dir+string(filepath.Separator)))
}

// Launch starts one stage under the driver's isolation, detached, with its
// output written to a file the stage cannot write. A wrapper script records the exit status in a
// second file, because the exit status of a reaped child is lost and this
// process may have exited before anyone asks for it.
func (d *Driver) Launch(ctx context.Context, spec StageSpec) (StageHandle, error) {
	if err := d.Preflight(ctx); err != nil {
		return StageHandle{}, err
	}
	if len(spec.Argv) == 0 {
		return StageHandle{}, errors.New("launch stage: argv is empty")
	}
	if strings.TrimSpace(spec.LogPath) == "" {
		return StageHandle{}, errors.New("launch stage: log path is empty")
	}
	if err := d.checkNetwork(spec); err != nil {
		return StageHandle{}, err
	}
	// A stage with no PATH resolves nothing, not even srt, whose shebang
	// needs node. It fails with exit code 127 and an empty log, which is the
	// kind of unexplained failure this driver must not produce.
	base := Environment(d.config.Lookup)
	if !hasPath(base) {
		return StageHandle{}, fmt.Errorf("%w: the driver was composed with no PATH, so a stage could run nothing", ErrNotReady)
	}
	logDir := filepath.Dir(spec.LogPath)
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return StageHandle{}, fmt.Errorf("launch stage %s: %w", spec.Name, err)
	}
	run, err := d.prepare(spec, d.Profile(spec), func(ext string) string { return sidecar(spec.LogPath, ext) })
	if err != nil {
		return StageHandle{}, err
	}
	started := false
	defer func() {
		if !started {
			run.refusals.close(0)
		}
	}()
	statusPath := sidecar(spec.LogPath, ".status")
	_ = os.Remove(statusPath)
	_ = os.Remove(statusPath + ".part")

	launcher := exec.Command("/bin/sh", "-c", wrapperScript(run.argv, statusPath)) //nolint:gosec,noctx // a quoted argv; the stage outlives this context by design
	launcher.Dir = spec.Workdir
	launcher.Env = run.environment(d.environment(base, spec))
	log, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // the consumer's own log path
	if err != nil {
		return StageHandle{}, fmt.Errorf("launch stage %s: open log: %w", spec.Name, err)
	}
	defer func() { _ = log.Close() }()
	// Stdin stays nil, which gives the stage the null device. A program that
	// reads an inherited stdin waits on it, and a detached stage whose stdin
	// is a pipe that nobody closes waits forever.
	launcher.Stdout, launcher.Stderr = log, log
	launcher.ExtraFiles = run.refusals.files()
	launcher.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := launcher.Start(); err != nil {
		return StageHandle{}, fmt.Errorf("launch stage %s: %w", spec.Name, err)
	}
	// The wrapper and the launcher hold the pipe's write end now, so the
	// delivery ends when the stage's launcher has exited.
	started = true
	run.refusals.deliver(spec.OnRefused)
	run.refusals.started()
	pid := launcher.Process.Pid
	// The start time is read before the child is reaped. A stage that has
	// already exited is a zombie at this point, and a zombie still reports
	// its start time; a reaped process reports nothing.
	start, err := startTime(pid)
	if err != nil {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = launcher.Wait()
		return StageHandle{}, fmt.Errorf("launch stage %s: %w", spec.Name, err)
	}
	// The child is reaped in a goroutine rather than released. A released
	// child stays a zombie for the life of this process, and a long-running
	// server would accumulate one per stage. The wait only reaps; it sends no
	// signal, so the stage stays detached and is reparented to init when this
	// process exits first.
	go func() { _ = launcher.Wait() }()
	return StageHandle{Driver: Host, ID: formatHandle(pid, start, spec.LogPath)}, nil
}

// Command renders one stage as an attached command: the driver's isolation
// with the policy Profile renders, then the argv, in the stage's workdir and environment, the
// same rendering, deny rules and network Launch uses. The caller sets its
// stdin, stdout and stderr, starts it and waits for it; the stage's exit code
// is the command's. Unlike a launched stage it is not detached and records no
// status: its pipes close when the calling process exits. It runs in a
// session and process group of its own, and ctx ending kills that whole
// group, because the isolation starts helper processes (srt's own, or the
// launcher that serves a Seatbelt stage's egress proxy) and a stage can
// leave a background process behind, and killing the first pid alone would
// leave both running. LogPath is not written; when it is set, its directory is still
// denied writing as in Launch.
//
// The policy files are written into a directory of its own under the system
// temporary directory, which the stage is denied writing. The returned
// cleanup removes that directory; call it after the command has been waited
// for, or when it is never started. It is idempotent, and nil when err is not.
// For a stage whose OnRefused is set, the command's ExtraFiles carry the
// pipe its refusals arrive on, and the cleanup waits up to two seconds for
// those still on it to be delivered; leave ExtraFiles as they are. Until the
// cleanup is called, that pipe and the goroutine delivering it stay open.
func (d *Driver) Command(ctx context.Context, spec StageSpec) (*exec.Cmd, func(), error) {
	if err := d.Preflight(ctx); err != nil {
		return nil, nil, err
	}
	if len(spec.Argv) == 0 {
		return nil, nil, errors.New("command stage: argv is empty")
	}
	if err := d.checkNetwork(spec); err != nil {
		return nil, nil, err
	}
	base := Environment(d.config.Lookup)
	if !hasPath(base) {
		return nil, nil, fmt.Errorf("%w: the driver was composed with no PATH, so a stage could run nothing", ErrNotReady)
	}
	dir, err := os.MkdirTemp("", "hostsandbox-")
	if err != nil {
		return nil, nil, fmt.Errorf("command stage %s: %w", spec.Name, err)
	}
	// Removing the directory is best effort: the cleanup has no error to
	// return, and a leftover settings file holds the policy and no secret.
	removeDir := func() { _ = os.RemoveAll(dir) }
	profile := d.Profile(spec)
	profile.DenyWrites = append(profile.DenyWrites, dir)
	run, err := d.prepare(spec, profile, func(ext string) string { return filepath.Join(dir, "stage"+ext) })
	if err != nil {
		removeDir()
		return nil, nil, err
	}
	command := exec.CommandContext(ctx, run.argv[0], run.argv[1:]...) //nolint:gosec // the consumer's argv, never a shell fragment
	command.Dir = spec.Workdir
	command.Env = run.environment(d.environment(base, spec))
	command.ExtraFiles = run.refusals.files()
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.Cancel = func() error { return killGroup(command.Process.Pid) }
	run.refusals.deliver(spec.OnRefused)
	cleanup := func() {
		run.refusals.close(refusalFlush)
		removeDir()
	}
	return command, cleanup, nil
}

// killGroup sends SIGKILL to the process group pid leads. A group that has
// already emptied reports os.ErrProcessDone, which exec.Cmd takes as a
// command that finished on its own rather than one Cancel failed to end.
func killGroup(pid int) error {
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// prepared is how one stage runs: the program and its arguments, the
// variables it needs beside the stage's own environment, and the pipe its
// refusals arrive on, nil unless its OnRefused is set and its network goes
// through the egress proxy.
type prepared struct {
	argv     []string
	env      []string
	refusals *refusalPipe
	// launcher says argv starts this program again as the stage's launcher,
	// which runs outside the sandbox.
	launcher bool
}

// environment is the environment the stage's first process starts with: the
// stage's own, then what the driver adds. A launcher starts without the
// dynamic loader's variables (DYLD_*), which would load a library a stage
// left in its workspace into the launcher, outside the sandbox: this
// program, unlike /bin/sh and sandbox-exec, is not a system binary the
// loader ignores them for, and the stage never received them through
// sandbox-exec before.
func (p prepared) environment(stage []string) []string {
	env := append(stage, p.env...)
	if p.launcher {
		env = slices.DeleteFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "DYLD_") })
	}
	return env
}

// prepare writes the policy a stage runs under into the files policy names
// by extension, and returns how to run the stage under it.
func (d *Driver) prepare(spec StageSpec, profile Profile, policy func(ext string) string) (prepared, error) {
	if d.Isolation() == IsolationSeatbelt {
		return d.prepareSeatbelt(spec, profile, policy)
	}
	srt, err := d.config.Look("srt")
	if err != nil {
		return prepared{}, d.notReady(ConditionMissing, "srt")
	}
	body, err := Render(profile).Encode()
	if err != nil {
		return prepared{}, err
	}
	path := policy(".srt.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return prepared{}, fmt.Errorf("stage %s: %w", spec.Name, err)
	}
	// The "--" is required. srt parses options anywhere in its arguments
	// unless they are separated, so an argv containing -d, -s, -c, -V or -h
	// would have them consumed by srt.
	return prepared{argv: append([]string{srt, "--settings", path, "--"}, spec.Argv...)}, nil
}

// prepareSeatbelt runs a stage under this program started again as its
// launcher (Main), which keeps this program's descriptors from it. For a
// stage with no network the profile is rendered here and the launcher
// becomes sandbox-exec; for one with an allowlist or a deny list, the
// launcher serves the egress proxy and renders the profile once it knows the
// proxy's port.
func (d *Driver) prepareSeatbelt(spec StageSpec, profile Profile, policy func(ext string) string) (prepared, error) {
	path := policy(".sb")
	proxy := proxiedStage(spec)
	if !proxy {
		text, err := RenderSeatbelt(profile, 0)
		if err != nil {
			return prepared{}, err
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return prepared{}, fmt.Errorf("stage %s: %w", spec.Name, err)
		}
	}
	self, err := executable()
	if err != nil {
		return prepared{}, fmt.Errorf("stage %s: finding this program to launch the stage with: %w", spec.Name, err)
	}
	body, err := json.Marshal(stageFile{Profile: profile, Argv: spec.Argv, SandboxExec: sandboxExec, Policy: path, Local: localDestinations, Refusals: proxy && spec.OnRefused != nil, NoProxy: !proxy}, json.Deterministic(true))
	if err != nil {
		return prepared{}, fmt.Errorf("stage %s: %w", spec.Name, err)
	}
	stage := policy(".stage.json")
	if err := os.WriteFile(stage, body, 0o600); err != nil {
		return prepared{}, fmt.Errorf("stage %s: %w", spec.Name, err)
	}
	run := prepared{argv: []string{self}, env: []string{stageFileVariable + "=" + stage}, launcher: true}
	if proxy && spec.OnRefused != nil {
		if run.refusals, err = newRefusalPipe(); err != nil {
			return prepared{}, fmt.Errorf("stage %s: %w", spec.Name, err)
		}
	}
	return run, nil
}

// proxied reports whether a stage's network needs the egress proxy: an
// allowlist that names a host, or a deny list. An empty allowlist is no
// network.
func proxied(network Network) bool {
	return network.Mode == NetworkAllowlist && len(sorted(network.Domains)) > 0 || network.Mode == NetworkDenylist
}

// proxiedStage reports whether a stage runs beside the egress proxy: when
// its network needs it, and for an empty allowlist whose refusals are
// reported, which the proxy, admitting nothing, makes and reports, in a
// program that can run the proxy. Without one, an empty allowlist is no
// network, as it always was.
func proxiedStage(spec StageSpec) bool {
	return proxied(spec.Network) || spec.Network.Mode == NetworkAllowlist && spec.OnRefused != nil && launcherInstalled.Load()
}

// noLauncher is the refusal of Seatbelt in a program whose main did not call
// Main.
func (d *Driver) noLauncher() *NotReadyError {
	err := d.notReady(ConditionNoLauncher)
	err.Remediation = "This program does not call hostsandbox.Main at the start of main, so no stage can run under Seatbelt: " +
		"every stage runs under a launcher the driver starts from this program, which keeps this program's descriptors from the stage and serves its network's proxy. " +
		"Call hostsandbox.Main() as the first statement of main, or compose the driver with Isolation: IsolationSRT."
	return err
}

// wrapperScript returns the shell script the driver runs: the stage's command
// followed by a record of its exit status. The status is written to a
// temporary file and renamed, so it appears whole or not at all. Written in
// place, it could be observed empty, with the process exited and the file
// present but not yet written, which would read as a stage the driver lost.
func wrapperScript(command []string, statusPath string) string {
	part := ShellQuote(statusPath + ".part")
	return fmt.Sprintf("%s\ncode=$?\nprintf %%s $code > %s\nmv -f %s %s\n",
		ShellJoin(command), part, part, ShellQuote(statusPath))
}

// hasPath reports whether an environment has a non-empty PATH.
func hasPath(environ []string) bool {
	for _, entry := range environ {
		if name, value, found := strings.Cut(entry, "="); found && name == "PATH" && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// environment returns the environment the stage runs with: the allowlisted
// base, the HOME and TERM this driver sets, and the stage's own variables.
// Credentials named in EnvFile travel here rather than on a command line, so
// they never appear in the process table.
func (d *Driver) environment(base []string, spec StageSpec) []string {
	environment := append([]string(nil), base...)
	environment = append(environment, "HOME="+d.config.Home, "TERM=dumb")
	for name, value := range spec.Env {
		environment = append(environment, name+"="+value)
	}
	return environment
}

// Observe reports whether the stage is alive. A stage is finished once its
// wrapper has written the status file. Otherwise it is running only if the pid
// is alive and started when the handle says it did; a pid the operating system
// has reused fails that test.
func (d *Driver) Observe(_ context.Context, handle StageHandle) (StageStatus, error) {
	pid, start, logPath, err := parseHandle(handle)
	if err != nil {
		return StageStatus{}, err
	}
	statusPath := sidecar(logPath, ".status")
	if code, ok := readStatus(statusPath); ok {
		return StageStatus{ExitCode: code}, nil
	}
	if isStage(pid, start) {
		return StageStatus{Running: true}, nil
	}
	// The process is not observably alive and there is no status yet. The
	// wrapper records its status before it exits, so the two observations
	// race: the process can be gone before the rename has completed. Wait a
	// bounded time rather than report a finished stage as lost, because an
	// exit read as gone fails a run that succeeded.
	for range 10 {
		time.Sleep(20 * time.Millisecond)
		if code, ok := readStatus(statusPath); ok {
			return StageStatus{ExitCode: code}, nil
		}
		if isStage(pid, start) {
			return StageStatus{Running: true}, nil
		}
	}
	return StageStatus{Gone: true}, nil
}

// Output streams the stage's log from an offset. The driver writes the log
// into a directory no stage may write, so a stage cannot rewrite its own
// transcript.
func (d *Driver) Output(_ context.Context, handle StageHandle, offset int64) (io.ReadCloser, error) {
	_, _, logPath, err := parseHandle(handle)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(logPath) //nolint:gosec // the path comes from this package's own handle
	if errors.Is(err, os.ErrNotExist) {
		return io.NopCloser(strings.NewReader("")), nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// Stop ends everything of the stage that is still running, together with its
// whole process group: the stage while it runs, and after its main process
// has exited, whatever it left running in the group. srt starts helper
// processes, and a stage can leave a background process behind when it
// exits, so signaling one pid would leave either running. Stop sends SIGTERM,
// waits for the grace period for the group to empty, then sends SIGKILL.
//
// The group is signaled only while it provably is the stage's, as
// stageGroup.alive describes, so a pid the operating system has handed to
// another process is never signaled. A group whose leader died without
// recording an exit status before Stop was called cannot be proven, and is
// left alone.
func (d *Driver) Stop(ctx context.Context, handle StageHandle) error {
	pid, start, logPath, err := parseHandle(handle)
	if err != nil {
		return err
	}
	group := &stageGroup{pid: pid, start: start, statusPath: sidecar(logPath, ".status")}
	if !group.alive() {
		return nil
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	deadline := time.Now().Add(d.config.StopGrace)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			group.kill()
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
		if !group.alive() {
			return nil
		}
	}
	group.kill()
	return nil
}

// stageGroup is the process group a stage runs in. The wrapper starts under
// setsid, so the group's id is the wrapper's pid, and every process the stage
// starts belongs to the group unless it leaves the group itself.
type stageGroup struct {
	pid        int
	start      int64
	statusPath string
	// seen is the latest time, in Unix seconds, at which the stage is known
	// to have been running: when its leader was last observed alive, or
	// when it recorded its exit status. Zero means no such time is known.
	seen int64
}

// alive reports whether the group still holds a process of the stage.
//
// While the leader is alive, the pid and start time in the handle identify
// it, as in Observe. A pid held by another process means the stage's group
// has emptied: the operating system does not reuse a pid while a process
// group of that id has members.
//
// Once the leader has exited, a group under its id is the stage's only if one
// of its members started no later than seen. A group formed later under the
// same id, by a process that received the pid after the stage's group
// emptied, has only members started after the leader exited, which is after
// seen. Start times are read in whole seconds, so a pid handed out again
// within about a second of when the stage was last seen would pass; that
// needs the whole pid space to be cycled in that second, and is the accepted
// limit of the check.
func (g *stageGroup) alive() bool {
	if syscall.Kill(-g.pid, 0) != nil {
		// The group has no member, or none this process may signal.
		return false
	}
	if err := syscall.Kill(g.pid, 0); !errors.Is(err, syscall.ESRCH) {
		started, err := startTime(g.pid)
		if err == nil && started == g.start {
			g.seen = max(g.seen, time.Now().Unix())
			return true
		}
		if err == nil {
			return false
		}
		// The leader exited between the two reads.
	}
	if info, err := os.Stat(g.statusPath); err == nil {
		g.seen = max(g.seen, info.ModTime().Unix())
	}
	if g.seen == 0 {
		return false
	}
	starts, err := groupStarts(g.pid)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(starts, func(started int64) bool { return started <= g.seen })
}

// kill sends SIGKILL to the group if it still holds a process of the stage.
func (g *stageGroup) kill() {
	if g.alive() {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
}

// Discard stops the stage and whatever it left running. There is nothing
// else to remove: this driver creates no image, container or volume, and the
// log directory is the consumer's.
func (d *Driver) Discard(ctx context.Context, handle StageHandle) error {
	return d.Stop(ctx, handle)
}

// sidecar names a file the driver keeps beside the log: the log path with its
// extension replaced. The settings file is ".srt.json" and the status file is
// ".status", so a handle, which carries only the log path, locates both.
func sidecar(logPath, ext string) string {
	return strings.TrimSuffix(logPath, filepath.Ext(logPath)) + ext
}

// formatHandle renders the handle id: the pid, the start time in Unix seconds,
// and the log path, which may itself contain colons and therefore comes last.
func formatHandle(pid int, start int64, logPath string) string {
	return fmt.Sprintf("pid:%d@%d:%s", pid, start, logPath)
}

func parseHandle(handle StageHandle) (int, int64, string, error) {
	if err := MatchHandle(Host, handle); err != nil {
		return 0, 0, "", err
	}
	rest, ok := strings.CutPrefix(handle.ID, "pid:")
	if !ok {
		return 0, 0, "", fmt.Errorf("%w: %q has no pid prefix", ErrInvalidHandle, handle.ID)
	}
	identity, logPath, ok := strings.Cut(rest, ":")
	if !ok || logPath == "" {
		return 0, 0, "", fmt.Errorf("%w: %q names no log", ErrInvalidHandle, handle.ID)
	}
	pidText, startText, ok := strings.Cut(identity, "@")
	if !ok {
		return 0, 0, "", fmt.Errorf("%w: %q carries no start time", ErrInvalidHandle, handle.ID)
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid <= 0 {
		return 0, 0, "", fmt.Errorf("%w: %q has a malformed pid", ErrInvalidHandle, handle.ID)
	}
	start, err := strconv.ParseInt(startText, 10, 64)
	if err != nil {
		return 0, 0, "", fmt.Errorf("%w: %q has a malformed start time", ErrInvalidHandle, handle.ID)
	}
	return pid, start, logPath, nil
}

func readStatus(path string) (int, bool) {
	body, err := os.ReadFile(path) //nolint:gosec // the path comes from this package's own handle
	if err != nil {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil {
		return 0, false
	}
	return code, true
}

// isStage reports whether the process under pid is alive and is the stage
// the handle names: alive by signal zero, and started when the handle says.
func isStage(pid int, start int64) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	observed, err := startTime(pid)
	return err == nil && observed == start
}

// psStartLayout is the lstart format ps prints under the C locale on macOS
// and on procps: "Sat Sep 12 21:17:31 2026".
const psStartLayout = "Mon Jan _2 15:04:05 2006"

// psEnv is the environment ps runs in. ps prints a start time in its locale
// and its time zone, so both are pinned: the date parses on every machine, and
// a machine that moves to another zone reads the same start time as before.
func psEnv() []string {
	return append(os.Environ(), "LC_ALL=C", "TZ=UTC")
}

// startTime is the process start time in Unix seconds, read through ps so
// that one code path serves macOS and Linux, in the environment psEnv pins.
var startTime = func(pid int) (int64, error) {
	command := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "lstart=") //nolint:gosec,noctx // a fixed command over an integer pid
	command.Env = psEnv()
	output, err := command.Output()
	if err != nil {
		return 0, fmt.Errorf("read start time of pid %d: %w", pid, err)
	}
	started, err := parseStart(strings.Fields(string(output)))
	if err != nil {
		return 0, fmt.Errorf("read start time of pid %d: %w", pid, err)
	}
	return started, nil
}

// groupStarts is the start time, in Unix seconds, of every process in the
// process group pgid, read through ps as startTime is. Every process is
// listed and filtered here, because ps selects by process group differently
// on macOS and on procps.
var groupStarts = func(pgid int) ([]int64, error) {
	command := exec.Command("ps", "-A", "-o", "pgid=,lstart=") //nolint:gosec,noctx // a fixed command
	command.Env = psEnv()
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("list process group %d: %w", pgid, err)
	}
	starts, err := parseGroupStarts(string(output), pgid)
	if err != nil {
		return nil, fmt.Errorf("list process group %d: %w", pgid, err)
	}
	return starts, nil
}

// parseGroupStarts reads the start times of the processes in group pgid from
// ps output with one process per line: the group id, then the start time.
func parseGroupStarts(output string, pgid int) ([]int64, error) {
	var starts []int64
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != strconv.Itoa(pgid) {
			continue
		}
		started, err := parseStart(fields[1:])
		if err != nil {
			return nil, err
		}
		starts = append(starts, started)
	}
	return starts, nil
}

// parseStart reads a start time printed in psStartLayout, split into fields.
func parseStart(fields []string) (int64, error) {
	text := strings.Join(fields, " ")
	started, err := time.ParseInLocation(psStartLayout, text, time.UTC)
	if err != nil {
		return 0, fmt.Errorf("ps printed %q: %w", text, err)
	}
	return started.Unix(), nil
}
