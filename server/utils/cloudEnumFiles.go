package utils

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const cloudEnumContainer = "ars0n-framework-v2-cloud_enum-1"

// CloudEnumFileDir is on the volume of the API, so uploaded lists survive a restart. A variable, so tests
// can use another folder.
var CloudEnumFileDir = "/tmp/cloud_enum_configs"

// CloudEnumFile is what the settings window shows about an uploaded list.
type CloudEnumFile struct {
	Name    string `json:"name"`
	Lines   int    `json:"lines"`
	Missing bool   `json:"missing,omitempty"`
}

// DescribeCloudEnumFile returns nil when no list was uploaded. The name is the one the person gave it.
func DescribeCloudEnumFile(path string) *CloudEnumFile {
	if path == "" {
		return nil
	}
	file := &CloudEnumFile{Name: filepath.Base(path)}
	content, err := os.ReadFile(path)
	if err != nil {
		file.Missing = true
		return file
	}
	for _, line := range strings.Split(string(content), "\n") {
		if strings.TrimSpace(line) != "" {
			file.Lines++
		}
	}
	return file
}

var cloudEnumFileNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._ -]+`)

// SaveCloudEnumFile stores an uploaded list under its own name, in a folder for this target and kind.
func SaveCloudEnumFile(scopeTargetID, kind, name string, content io.Reader) (string, error) {
	if _, err := uuid.Parse(scopeTargetID); err != nil {
		return "", fmt.Errorf("this is not a target: %w", err)
	}
	name = strings.TrimLeft(cloudEnumFileNameUnsafe.ReplaceAllString(filepath.Base(name), "_"), ". ")
	if len(name) > 100 {
		name = name[len(name)-100:]
	}
	if name == "" {
		name = kind + ".txt"
	}
	folder := filepath.Join(CloudEnumFileDir, scopeTargetID, kind)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(folder, name)
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(file, content)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return path, err
}

// RemoveCloudEnumFile deletes a list that this target no longer uses. A path outside the folder of the uploads
// or of another target, as an imported row can hold, is left alone.
func RemoveCloudEnumFile(scopeTargetID, path string) {
	inside, err := filepath.Rel(CloudEnumFileDir, path)
	if path == "" || err != nil || !filepath.IsLocal(inside) || !strings.Contains(inside, scopeTargetID) {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("[CLOUD-ENUM-CONFIG] Could not delete the old list %s: %v", path, err)
	}
}

// copyCloudEnumFile puts an uploaded list into the container. An error stops the scan: without its list
// cloud_enum would use another one, or none, and nobody would know.
func copyCloudEnumFile(ctx context.Context, path, containerPath string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("the uploaded file %s is gone. Open the Cloud Enum settings and upload it again or remove it", filepath.Base(path))
	}
	writeCtx, cancel := scanHousekeepingCtx(ctx)
	defer cancel()
	if err := writeContainerFile(writeCtx, cloudEnumContainer, containerPath, string(content)); err != nil {
		return fmt.Errorf("the uploaded file %s could not be sent to cloud_enum: %w", filepath.Base(path), err)
	}
	return nil
}
