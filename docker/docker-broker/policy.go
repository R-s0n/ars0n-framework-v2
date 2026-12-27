package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	// Scanner containers created by docker-compose follow ars0n-framework-v2-<service>-1.
	composeContainerRe = regexp.MustCompile(`^ars0n-framework-v2-[a-z0-9][a-z0-9_-]{0,62}-1$`)
	hexContainerIDRe   = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	safeEnvKeyRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	// Control-plane services that the broker MUST NEVER exec into, copy files into/from, kill, or remove.
	blockedControlContainers = map[string]bool{
		"ars0n-framework-v2-api-1":            true,
		"ars0n-framework-v2-db-1":             true,
		"ars0n-framework-v2-db-init-1":        true,
		"ars0n-framework-v2-nginx-1":          true,
		"ars0n-framework-v2-client-1":         true,
		"ars0n-framework-v2-mcp-server-1":     true,
		"ars0n-framework-v2-docker-broker-1":  true,
		"ars0n-framework-v2-session-keeper-1": true,
		"ars0n-framework-v2-caddy-1":          true,
		"ars0n-framework-v2-oracle-1":         true,
	}

	// Pinned ephemeral images explicitly permitted for `docker run`.
	allowedRunImages = map[string]bool{
		"caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08": true,
		"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862":        true,
	}
)

// ValidatedCommand holds the sanitized docker argv ready to execute plus any runtime checks needed
// (e.g. verifying an ephemeral container ID carries label ars0n.scan_id before removal).
type ValidatedCommand struct {
	Subcommand            string
	Args                  []string
	TargetContainer       string
	RequireScanLabelOnIDs []string
}

func isAllowedScannerContainer(name string) bool {
	if !composeContainerRe.MatchString(name) {
		return false
	}
	return !blockedControlContainers[name]
}

func isAllowedInspectTarget(name string) bool {
	if name == "ars0n-framework-v2-oracle-1" {
		return true
	}
	return isAllowedScannerContainer(name)
}

// ValidateCopyTarget verifies a docker cp target container and container-side path.
func ValidateCopyTarget(container, containerPath string) error {
	if !isAllowedScannerContainer(container) {
		return fmt.Errorf("container %q is not an allowlisted scanner container", container)
	}
	if strings.TrimSpace(containerPath) == "" || strings.ContainsRune(containerPath, 0) {
		return errors.New("container path is empty or contains null byte")
	}
	if !strings.HasPrefix(containerPath, "/") {
		return errors.New("container path must be absolute")
	}
	return nil
}

// ValidateDockerCommand enforces strict allowlist policy on docker CLI arguments coming from api.
func ValidateDockerCommand(rawArgs []string) (*ValidatedCommand, error) {
	if len(rawArgs) == 0 {
		return nil, errors.New("empty docker command")
	}
	args := rawArgs
	if args[0] == "docker" || strings.HasSuffix(args[0], "/docker") {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, errors.New("missing docker subcommand")
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "exec":
		return validateExec(rest)
	case "run":
		return validateRun(rest)
	case "ps":
		return validatePs(rest)
	case "inspect":
		return validateInspect(rest)
	case "rm", "kill":
		return validateRmOrKill(sub, rest)
	default:
		return nil, fmt.Errorf("docker subcommand %q is forbidden by broker policy", sub)
	}
}

func validateExec(rest []string) (*ValidatedCommand, error) {
	out := []string{"exec"}
	i := 0
	for i < len(rest) {
		a := rest[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch {
		case a == "-i" || a == "--interactive":
			out = append(out, a)
			i++
		case a == "-e" || a == "--env":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for -e")
			}
			if err := validateEnvPair(rest[i+1]); err != nil {
				return nil, err
			}
			out = append(out, "-e", rest[i+1])
			i += 2
		case strings.HasPrefix(a, "--env=") || strings.HasPrefix(a, "-e="):
			val := a[strings.IndexByte(a, '=')+1:]
			if err := validateEnvPair(val); err != nil {
				return nil, err
			}
			out = append(out, a)
			i++
		case a == "-w" || a == "--workdir":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for -w")
			}
			if !strings.HasPrefix(rest[i+1], "/") || strings.Contains(rest[i+1], "..") {
				return nil, fmt.Errorf("invalid workdir %q", rest[i+1])
			}
			out = append(out, "-w", rest[i+1])
			i += 2
		default:
			return nil, fmt.Errorf("docker exec flag %q is forbidden by broker policy", a)
		}
	}
	if i >= len(rest) {
		return nil, errors.New("docker exec missing container name")
	}
	container := rest[i]
	if !isAllowedScannerContainer(container) {
		return nil, fmt.Errorf("docker exec into container %q is forbidden by broker policy", container)
	}
	if i+1 >= len(rest) {
		return nil, errors.New("docker exec missing command to run")
	}
	out = append(out, rest[i:]...)
	return &ValidatedCommand{Subcommand: "exec", Args: out, TargetContainer: container}, nil
}

func validateRun(rest []string) (*ValidatedCommand, error) {
	runFlags := []string{}
	i := 0
	for i < len(rest) {
		a := rest[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch {
		case a == "--rm" || a == "-i" || a == "--interactive":
			runFlags = append(runFlags, a)
			i++
		case a == "--label":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for --label")
			}
			if !strings.HasPrefix(rest[i+1], "ars0n.scan_id=") {
				return nil, fmt.Errorf("docker run label %q is not permitted", rest[i+1])
			}
			runFlags = append(runFlags, "--label", rest[i+1])
			i += 2
		case strings.HasPrefix(a, "--label="):
			val := strings.TrimPrefix(a, "--label=")
			if !strings.HasPrefix(val, "ars0n.scan_id=") {
				return nil, fmt.Errorf("docker run label %q is not permitted", val)
			}
			runFlags = append(runFlags, a)
			i++
		case a == "-e" || a == "--env":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for -e")
			}
			if err := validateEnvPair(rest[i+1]); err != nil {
				return nil, err
			}
			runFlags = append(runFlags, "-e", rest[i+1])
			i += 2
		case strings.HasPrefix(a, "--env="):
			val := strings.TrimPrefix(a, "--env=")
			if err := validateEnvPair(val); err != nil {
				return nil, err
			}
			runFlags = append(runFlags, a)
			i++
		default:
			return nil, fmt.Errorf("docker run flag %q is forbidden by broker policy", a)
		}
	}
	if i >= len(rest) {
		return nil, errors.New("docker run missing image")
	}
	image := rest[i]
	if !allowedRunImages[image] {
		return nil, fmt.Errorf("docker run image %q is not in broker allowlist", image)
	}

	// Enforce mandatory container hardening on every ephemeral scanner run.
	out := []string{
		"run",
		"--user=1000:1000",
		"-e", "HOME=/tmp",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=256",
		"--memory=1g",
	}
	if netName := strings.TrimSpace(os.Getenv("BROKER_SCANNER_NETWORK")); netName != "" {
		out = append(out, "--network="+netName)
	}
	out = append(out, runFlags...)
	out = append(out, rest[i:]...)
	return &ValidatedCommand{Subcommand: "run", Args: out}, nil
}

func validatePs(rest []string) (*ValidatedCommand, error) {
	out := []string{"ps"}
	i := 0
	for i < len(rest) {
		a := rest[i]
		switch {
		case a == "-q" || a == "--quiet" || a == "-a" || a == "--all":
			out = append(out, a)
			i++
		case a == "--filter" || a == "-f":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for --filter")
			}
			f := rest[i+1]
			if !strings.HasPrefix(f, "name=ars0n-framework-v2-") && !strings.HasPrefix(f, "label=ars0n.scan_id=") {
				return nil, fmt.Errorf("docker ps filter %q is not permitted", f)
			}
			out = append(out, "--filter", f)
			i += 2
		case a == "--format":
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for --format")
			}
			out = append(out, "--format", rest[i+1])
			i += 2
		default:
			return nil, fmt.Errorf("docker ps arg %q is forbidden by broker policy", a)
		}
	}
	return &ValidatedCommand{Subcommand: "ps", Args: out}, nil
}

func validateInspect(rest []string) (*ValidatedCommand, error) {
	out := []string{"inspect"}
	targets := 0
	i := 0
	for i < len(rest) {
		a := rest[i]
		if a == "--format" || a == "-f" {
			if i+1 >= len(rest) {
				return nil, errors.New("missing value for --format")
			}
			out = append(out, a, rest[i+1])
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--format=") {
			out = append(out, a)
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("docker inspect flag %q is forbidden by broker policy", a)
		}
		if !isAllowedInspectTarget(a) {
			return nil, fmt.Errorf("docker inspect target %q is forbidden by broker policy", a)
		}
		out = append(out, a)
		targets++
		i++
	}
	if targets == 0 {
		return nil, errors.New("docker inspect requires at least one allowlisted container")
	}
	return &ValidatedCommand{Subcommand: "inspect", Args: out}, nil
}

func validateRmOrKill(sub string, rest []string) (*ValidatedCommand, error) {
	out := []string{sub}
	var labelCheckIDs []string
	targets := 0
	for _, a := range rest {
		if a == "-f" || a == "--force" {
			out = append(out, a)
			continue
		}
		if strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("docker %s flag %q is forbidden by broker policy", sub, a)
		}
		if hexContainerIDRe.MatchString(a) {
			labelCheckIDs = append(labelCheckIDs, a)
			out = append(out, a)
			targets++
			continue
		}
		return nil, fmt.Errorf("docker %s target %q is forbidden (only ephemeral labelled scan container IDs may be removed)", sub, a)
	}
	if targets == 0 {
		return nil, fmt.Errorf("docker %s requires a container ID", sub)
	}
	return &ValidatedCommand{
		Subcommand:            sub,
		Args:                  out,
		RequireScanLabelOnIDs: labelCheckIDs,
	}, nil
}

func validateEnvPair(pair string) error {
	eq := strings.IndexByte(pair, '=')
	key := pair
	if eq >= 0 {
		key = pair[:eq]
	}
	if !safeEnvKeyRe.MatchString(key) {
		return fmt.Errorf("invalid environment variable name %q", key)
	}
	if strings.ContainsRune(pair, 0) {
		return errors.New("environment variable contains null byte")
	}
	return nil
}
