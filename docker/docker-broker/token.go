package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	secretTokenFile = "/run/secrets/ars0n_broker_token"
	minTokenLength  = 16
)

// loadBrokerToken returns the token callers must send, and where it came from. The docker shim in the
// api (server/cmd/docker-shim) looks in the same places in the same order, so keep the two alike:
// ARS0N_BROKER_TOKEN, then the Docker secret, then ARS0N_BROKER_TOKEN_FILE. That last file is made
// here on the first start, so that every install has its own token.
func loadBrokerToken(secretFile string) (token, source string, err error) {
	if token = strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN")); token != "" {
		if len(token) < minTokenLength {
			return "", "", fmt.Errorf("ARS0N_BROKER_TOKEN is shorter than %d characters", minTokenLength)
		}
		return token, "ARS0N_BROKER_TOKEN", nil
	}
	if token, err = readTokenFile(secretFile); err == nil {
		return token, secretFile, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	file := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN_FILE"))
	if file == "" {
		return "", "", errors.New("set ARS0N_BROKER_TOKEN or ARS0N_BROKER_TOKEN_FILE")
	}
	token, err = readTokenFile(file)
	if errors.Is(err, os.ErrNotExist) {
		token, err = createTokenFile(file)
	}
	if err != nil {
		return "", "", fmt.Errorf("%w. Put ARS0N_BROKER_TOKEN=<at least %d random characters> in .env to go on without this file", err, minTokenLength)
	}
	return token, file, nil
}

func readTokenFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < minTokenLength {
		return "", fmt.Errorf("the token in %s is shorter than %d characters", path, minTokenLength)
	}
	return token, nil
}

// createTokenFile writes a random token that only this user can read. The rename makes it appear in
// one step, so the api never reads half of it.
func createTokenFile(path string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".token-*") // Mode 0600.
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(token + "\n")
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return "", err
	}
	return token, nil
}
