package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type childProcess struct {
	name    string
	command *exec.Cmd
	done    chan struct{}
	exitErr error
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	webDir, err := os.Getwd()
	if err != nil {
		return err
	}
	if filepath.Base(webDir) != "web" {
		return errors.New("run this launcher from the web directory")
	}
	workspace := filepath.Dir(webDir)
	projects := []struct {
		name string
		dir  string
		port int
	}{
		{name: "split-token", dir: filepath.Join(workspace, "mergetokens"), port: 8080},
		{name: "chunked-pq", dir: filepath.Join(workspace, "ptokens"), port: 8081},
		{name: "ed25519-jwt", dir: filepath.Join(workspace, "normaltokens"), port: 8082},
	}
	for _, port := range []int{8080, 8081, 8082, 8090} {
		if err := ensurePortAvailable(port); err != nil {
			return err
		}
	}
	for _, project := range projects {
		if _, err := os.Stat(filepath.Join(project.dir, "go.mod")); err != nil {
			return fmt.Errorf("project %s is unavailable at %s: %w", project.name, project.dir, err)
		}
	}

	tempDir, err := os.MkdirTemp("", "token-comparison-")
	if err != nil {
		return fmt.Errorf("create temporary build directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	splitKeys, err := generateKeys(projects[0].dir)
	if err != nil {
		return fmt.Errorf("generate split-token lab keys: %w", err)
	}
	pqKeys, err := generateKeys(projects[1].dir)
	if err != nil {
		return fmt.Errorf("generate chunked JWT lab keys: %w", err)
	}
	edKeys, err := generateKeys(projects[2].dir)
	if err != nil {
		return fmt.Errorf("generate Ed25519 JWT lab keys: %w", err)
	}

	binaries := map[string]string{
		"split-token": filepath.Join(tempDir, "split-token-server"),
		"chunked-pq":  filepath.Join(tempDir, "chunked-pq-server"),
		"ed25519-jwt": filepath.Join(tempDir, "ed25519-jwt-server"),
		"web":         filepath.Join(tempDir, "web-server"),
	}
	for _, project := range projects {
		if err := build(project.dir, binaries[project.name], "./cmd/server"); err != nil {
			return fmt.Errorf("build %s: %w", project.name, err)
		}
	}
	if err := build(webDir, binaries["web"], "."); err != nil {
		return fmt.Errorf("build web frontend: %w", err)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	children := make([]*childProcess, 0, 4)
	defer func() {
		stopChildren(children)
	}()

	if !tcpAvailable("127.0.0.1:6379") {
		valkeyBinary, err := findValkeyServer()
		if err != nil {
			return err
		}
		valkey, err := startChild("valkey", valkeyBinary, []string{
			"--bind", "127.0.0.1", "--port", "6379",
			"--save", "", "--appendonly", "no", "--protected-mode", "yes",
			"--dir", tempDir,
		}, os.Environ())
		if err != nil {
			return err
		}
		children = append(children, valkey)
		if err := waitForTCP(valkey, "127.0.0.1:6379", 10*time.Second); err != nil {
			return err
		}
		fmt.Println("Started temporary local Valkey (no persistence).")
	} else {
		fmt.Println("Using Valkey already listening on 127.0.0.1:6379.")
	}

	splitEnv := map[string]string{
		"LISTEN_ADDR":            "127.0.0.1:8080",
		"MODE":                   "all",
		"PUBLIC_BASE_URL":        "http://localhost:8080",
		"VALKEY_ADDR":            "127.0.0.1:6379",
		"VALKEY_URL":             "",
		"ISSUER_TOKEN":           splitKeys["ISSUER_TOKEN"],
		"CT_ED25519_SEED":        splitKeys["CT_ED25519_SEED"],
		"CT_ED25519_PUBLIC_KEY":  splitKeys["CT_ED25519_PUBLIC_KEY"],
		"PQT_MLDSA65_SEED":       splitKeys["PQT_MLDSA65_SEED"],
		"PQT_MLDSA65_PUBLIC_KEY": splitKeys["PQT_MLDSA65_PUBLIC_KEY"],
	}
	pqEnv := map[string]string{
		"LISTEN_ADDR":            "127.0.0.1:8081",
		"ISSUER_TOKEN":           pqKeys["ISSUER_TOKEN"],
		"PQT_MLDSA65_SEED":       pqKeys["PQT_MLDSA65_SEED"],
		"PQT_MLDSA65_PUBLIC_KEY": pqKeys["PQT_MLDSA65_PUBLIC_KEY"],
	}
	edEnv := map[string]string{
		"LISTEN_ADDR":            "127.0.0.1:8082",
		"TOKEN_TTL":              "2m",
		"ISSUER_TOKEN":           edKeys["ISSUER_TOKEN"],
		"JWT_ED25519_SEED":       edKeys["JWT_ED25519_SEED"],
		"JWT_ED25519_PUBLIC_KEY": edKeys["JWT_ED25519_PUBLIC_KEY"],
	}
	pqEnv["TOKEN_TTL"] = "2m"
	pqEnv["COOKIE_CHUNK_BYTES"] = "3500"
	webEnv := map[string]string{
		"WEB_ADDR":              "127.0.0.1:8090",
		"SPLIT_API_URL":         "http://127.0.0.1:8080",
		"ED_API_URL":            "http://127.0.0.1:8082",
		"PQ_API_URL":            "http://127.0.0.1:8081",
		"SPLIT_PUBLIC_BASE_URL": "http://localhost:8080",
		"SPLIT_ISSUER_TOKEN":    splitKeys["ISSUER_TOKEN"],
		"ED_ISSUER_TOKEN":       edKeys["ISSUER_TOKEN"],
		"PQ_ISSUER_TOKEN":       pqKeys["ISSUER_TOKEN"],
	}

	servers := []struct {
		name      string
		binary    string
		env       map[string]string
		healthURL string
	}{
		{"split-token", binaries["split-token"], splitEnv, "http://127.0.0.1:8080/healthz"},
		{"chunked-pq", binaries["chunked-pq"], pqEnv, "http://127.0.0.1:8081/healthz"},
		{"ed25519-jwt", binaries["ed25519-jwt"], edEnv, "http://127.0.0.1:8082/healthz"},
	}
	for _, server := range servers {
		child, err := startChild(server.name, server.binary, nil, environmentWith(server.env))
		if err != nil {
			return err
		}
		children = append(children, child)
		if err := waitForHTTP(ctx, child, server.healthURL, 15*time.Second); err != nil {
			return err
		}
		fmt.Printf("%s ready.\n", server.name)
	}

	web, err := startChild("web UI", binaries["web"], nil, environmentWith(webEnv))
	if err != nil {
		return err
	}
	children = append(children, web)
	if err := waitForHTTP(ctx, web, "http://127.0.0.1:8090/config.json", 10*time.Second); err != nil {
		return err
	}

	fmt.Println("All token APIs and the UI are ready: http://localhost:8090")
	fmt.Println("Issuer tokens are generated in memory and prefilled in the local UI; no keys are written to disk.")
	fmt.Println("Press Ctrl+C to stop the services.")
	return waitForStop(ctx, children)
}

func generateKeys(projectDir string) (map[string]string, error) {
	command := exec.Command("go", "run", "./cmd/keygen")
	command.Dir = projectDir
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("keygen failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	values := make(map[string]string)
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "export ") {
			continue
		}
		name, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if ok && name != "" && value != "" {
			values[name] = value
		}
	}
	if len(values) == 0 {
		return nil, errors.New("keygen returned no environment variables")
	}
	return values, nil
}

func build(projectDir, output, target string) error {
	command := exec.Command("go", "build", "-o", output, target)
	command.Dir = projectDir
	result, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(result)))
	}
	return nil
}

func startChild(name, executable string, args, environment []string) (*childProcess, error) {
	command := exec.Command(executable, args...)
	if environment != nil {
		command.Env = environment
	}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	child := &childProcess{name: name, command: command, done: make(chan struct{})}
	go func() {
		child.exitErr = command.Wait()
		close(child.done)
	}()
	return child, nil
}

func waitForHTTP(ctx context.Context, child *childProcess, endpoint string, timeout time.Duration) error {
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-child.done:
			return fmt.Errorf("%s exited during startup: %v", child.name, child.exitErr)
		default:
		}
		response, err := client.Get(endpoint)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s did not become ready at %s", child.name, endpoint)
}

func waitForTCP(child *childProcess, address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-child.done:
			return fmt.Errorf("%s exited during startup: %v", child.name, child.exitErr)
		default:
		}
		if tcpAvailable(address) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s did not start listening on %s", child.name, address)
}

func waitForStop(ctx context.Context, children []*childProcess) error {
	exits := make(chan *childProcess, len(children))
	for _, child := range children {
		go func(child *childProcess) {
			<-child.done
			exits <- child
		}(child)
	}
	select {
	case <-ctx.Done():
		return nil
	case child := <-exits:
		return fmt.Errorf("%s exited unexpectedly: %v", child.name, child.exitErr)
	}
}

func stopChildren(children []*childProcess) {
	for index := len(children) - 1; index >= 0; index-- {
		child := children[index]
		select {
		case <-child.done:
		default:
			_ = child.command.Process.Signal(os.Interrupt)
		}
	}
	for index := len(children) - 1; index >= 0; index-- {
		child := children[index]
		select {
		case <-child.done:
		case <-time.After(5 * time.Second):
			_ = child.command.Process.Kill()
			<-child.done
		}
	}
}

func ensurePortAvailable(port int) error {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("port %d is already in use; stop the existing service first", port)
	}
	return listener.Close()
}

func tcpAvailable(address string) bool {
	connection, err := net.DialTimeout("tcp", address, 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = connection.Close()
	return true
}

func findValkeyServer() (string, error) {
	for _, name := range []string{"valkey-server", "redis-server"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", errors.New("Valkey is required for split-token. Install Valkey or Redis and retry")
}

func environmentWith(overrides map[string]string) []string {
	values := make(map[string]string)
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if ok {
			values[name] = value
		}
	}
	for name, value := range overrides {
		values[name] = value
	}
	environment := make([]string, 0, len(values))
	for name, value := range values {
		environment = append(environment, name+"="+value)
	}
	return environment
}
