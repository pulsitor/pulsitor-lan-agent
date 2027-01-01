package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	releasesURL   = "https://github.com/pulsitor/pulsitor-lan-agent/releases"
	maxSumsSize   = 64 << 10
	maxBinarySize = 64 << 20
)

// Download stages the latest verified binary in a private directory owned and
// cleaned up by the caller. An empty path means the installed version is at least
// as new as the latest release.
func Download(ctx context.Context, current, directory string) (path, version string, err error) {
	return downloadRelease(ctx, current, directory, http.DefaultTransport)
}

func downloadRelease(ctx context.Context, current, directory string, transport http.RoundTripper) (string, string, error) {
	name, err := releaseAsset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", "", err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client := &http.Client{Transport: transport, CheckRedirect: releaseRedirect}
	tag, err := latestTag(ctx, client)
	if err != nil {
		return "", "", fmt.Errorf("checking the latest release: %w", err)
	}
	latest, err := releaseVersion(tag)
	if err != nil {
		return "", "", err
	}
	if current != "dev" {
		installed, err := releaseVersion(current)
		if err != nil {
			return "", "", fmt.Errorf("installed version: %w", err)
		}
		if slices.Compare(installed[:], latest[:]) >= 0 {
			return "", tag, nil
		}
	}

	// Both requests use the same tag even if a newer release arrives between them.
	base := releasesURL + "/download/" + tag + "/"
	var sums bytes.Buffer
	if err := fetchAsset(ctx, client, base+"SHA256SUMS", &sums, maxSumsSize); err != nil {
		return "", "", fmt.Errorf("downloading SHA256SUMS for %s: %w", tag, err)
	}
	expected, err := releaseChecksum(sums.String(), name)
	if err != nil {
		return "", "", err
	}

	path := filepath.Join(directory, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", err
	}
	hash := sha256.New()
	err = fetchAsset(ctx, client, base+name, io.MultiWriter(file, hash), maxBinarySize)
	if err == nil && !bytes.Equal(hash.Sum(nil), expected) {
		err = fmt.Errorf("SHA-256 checksum mismatch")
	}
	if err == nil && runtime.GOOS != "windows" {
		err = file.Chmod(0o755)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", "", fmt.Errorf("downloading %s for %s: %w", name, tag, err)
	}
	return path, tag, nil
}

func releaseAsset(goos, arch string) (string, error) {
	name := "pulsitor-lan-agent-" + goos + "-" + arch
	switch goos + "/" + arch {
	case "linux/amd64", "linux/arm64", "linux/arm", "linux/386", "darwin/arm64", "darwin/amd64":
		return name, nil
	case "windows/amd64", "windows/386", "windows/arm64":
		return name + ".exe", nil
	default:
		return "", fmt.Errorf("no release binary for %s/%s", goos, arch)
	}
}

// Only canonical stable tags can become part of a download URL.
func releaseVersion(tag string) ([3]uint64, error) {
	var parts [3]uint64
	_, err := fmt.Sscanf(tag, "v%d.%d.%d", &parts[0], &parts[1], &parts[2])
	if err != nil || fmt.Sprintf("v%d.%d.%d", parts[0], parts[1], parts[2]) != tag {
		return parts, fmt.Errorf("expected a stable release tag vX.Y.Z, got %q", tag)
	}
	return parts, nil
}

// GitHub redirects /latest to the release's tag page. Reading just the redirect
// avoids both the HTML page and the API's shared anonymous request quota.
func latestTag(ctx context.Context, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, releasesURL+"/latest", nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return "", fmt.Errorf("expected a release redirect, got HTTP %d", res.StatusCode)
	}
	location, err := res.Location()
	if err != nil {
		return "", err
	}
	tag, ok := strings.CutPrefix(location.String(), releasesURL+"/tag/")
	if !ok {
		return "", fmt.Errorf("unexpected GitHub release location")
	}
	return tag, nil
}

func releaseRedirect(req *http.Request, via []*http.Request) error {
	if req.Method == http.MethodHead {
		return http.ErrUseLastResponse
	}
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
		return fmt.Errorf("refusing release asset redirect")
	}
	switch req.URL.Host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	}
	return fmt.Errorf("unexpected release asset host %q", req.URL.Host)
}

func fetchAsset(ctx context.Context, client *http.Client, url string, dst io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	n, err := io.Copy(dst, io.LimitReader(res.Body, limit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > limit {
		return fmt.Errorf("expected between 1 and %d bytes", limit)
	}
	return nil
}

func releaseChecksum(sums, name string) ([]byte, error) {
	var expected []byte
	for line := range strings.SplitSeq(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		sum, err := hex.DecodeString(fields[0])
		if err != nil || len(sum) != sha256.Size || expected != nil {
			return nil, fmt.Errorf("invalid or duplicate SHA256SUMS entry for %s", name)
		}
		expected = sum
	}
	if expected == nil {
		return nil, fmt.Errorf("%s is missing from SHA256SUMS", name)
	}
	return expected, nil
}
