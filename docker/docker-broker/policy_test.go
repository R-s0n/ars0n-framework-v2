package main

import (
	"strings"
	"testing"
)

func TestValidateDockerCommandAllowsScannerExecAndPinnedRun(t *testing.T) {
	cases := [][]string{
		{"docker", "exec", "-e", "ARS0N_SCAN_ID=scan-1", "ars0n-framework-v2-nuclei-1", "nuclei", "-version"},
		{"docker", "exec", "-e", "ARS0N_SCAN_ID=scan-1", "-e", "TMPDIR=/tmp/vector-1-2.out.tmp", "ars0n-framework-v2-domdig-1", "node", "domdig.js"},
		{"exec", "-i", "ars0n-framework-v2-httpx-1", "httpx", "-silent"},
		{"run", "--label", "ars0n.scan_id=scan-2", "-e", "ARS0N_SCAN_ID=scan-2", "--rm",
			"caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08", "enum", "-d", "example.com"},
		{"run", "--rm",
			"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862", "example.com"},
		{"ps", "-q", "--filter", "label=ars0n.scan_id=abc123"},
		{"ps", "--filter", "name=ars0n-framework-v2-github-recon-1", "--format", "{{.Status}}"},
		{"inspect", "--format", "{{.Image}}", "ars0n-framework-v2-oracle-1"},
		{"inspect", "--format", "{{.Image}}", "ars0n-framework-v2-dalfox-1"},
		{"rm", "-f", "0123456789abcdef0123456789abcdef"},
	}

	for _, args := range cases {
		vc, err := ValidateDockerCommand(args)
		if err != nil {
			t.Errorf("expected allowed for %v, got error: %v", args, err)
			continue
		}
		if vc.Subcommand == "run" {
			joined := strings.Join(vc.Args, " ")
			if !strings.Contains(joined, "--cap-drop=ALL") || !strings.Contains(joined, "no-new-privileges:true") || !strings.Contains(joined, "--user=1000:1000") {
				t.Errorf("expected hardening flags injected into run args: %v", vc.Args)
			}
		}
		if vc.Subcommand == "exec" && vc.TargetContainer == "" {
			t.Errorf("expected TargetContainer populated for exec args %v", args)
		}
		if vc.Subcommand == "rm" && len(vc.RequireScanLabelOnIDs) != 1 {
			t.Errorf("expected RequireScanLabelOnIDs for rm, got %v", vc.RequireScanLabelOnIDs)
		}
	}
}

func TestValidateDockerCommandBlocksEscapesAndControlPlaneTargets(t *testing.T) {
	blocked := [][]string{
		// Control plane exec attempts
		{"exec", "ars0n-framework-v2-api-1", "sh"},
		{"exec", "ars0n-framework-v2-db-1", "psql"},
		{"exec", "ars0n-framework-v2-db-init-1", "sh"},
		{"exec", "ars0n-framework-v2-docker-broker-1", "sh"},
		{"exec", "ars0n-framework-v2-mcp-server-1", "sh"},
		{"exec", "ars0n-framework-v2-session-keeper-1", "sh"},
		{"exec", "ars0n-framework-v2-oracle-1", "sh"},
		{"exec", "some-other-host-container", "sh"},
		// Privilege escalation on exec
		{"exec", "--privileged", "ars0n-framework-v2-nuclei-1", "sh"},
		{"exec", "-u", "0", "ars0n-framework-v2-nuclei-1", "sh"},
		// Host escape attempts on run
		{"run", "--rm", "--privileged", "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"},
		{"run", "--rm", "-v", "/:/host", "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"},
		{"run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"},
		{"run", "--rm", "--pid=host", "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"},
		{"run", "--rm", "--network=host", "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"},
		{"run", "--rm", "alpine:latest", "sh"},
		// Forbidden subcommands
		{"build", "."},
		{"pull", "alpine"},
		{"volume", "ls"},
		{"network", "inspect", "bridge"},
		{"system", "info"},
		// Removing named container instead of labelled ephemeral ID
		{"rm", "-f", "ars0n-framework-v2-db-1"},
		{"rm", "-f", "ars0n-framework-v2-nuclei-1"},
		// Inspecting control plane
		{"inspect", "ars0n-framework-v2-db-1"},
		{"inspect", "ars0n-framework-v2-api-1"},
	}

	for _, args := range blocked {
		if vc, err := ValidateDockerCommand(args); err == nil {
			t.Errorf("SECURITY FAILURE: expected %v to be blocked, but allowed as %+v", args, vc)
		}
	}
}

func TestValidateCopyTarget(t *testing.T) {
	if err := ValidateCopyTarget("ars0n-framework-v2-nuclei-1", "/custom_templates/a.yaml"); err != nil {
		t.Fatalf("expected nuclei copy target allowed, got: %v", err)
	}
	if err := ValidateCopyTarget("ars0n-framework-v2-db-1", "/tmp/x"); err == nil {
		t.Fatal("expected db copy target blocked")
	}
	if err := ValidateCopyTarget("ars0n-framework-v2-api-1", "/tmp/x"); err == nil {
		t.Fatal("expected api copy target blocked")
	}
	if err := ValidateCopyTarget("ars0n-framework-v2-nuclei-1", "relative/path"); err == nil {
		t.Fatal("expected relative container path blocked")
	}
}
