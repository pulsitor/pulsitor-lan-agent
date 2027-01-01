package update

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleaseAssets(t *testing.T) {
	for _, platform := range []string{
		"linux/amd64", "linux/arm64", "linux/arm", "linux/386",
		"darwin/arm64", "darwin/amd64", "windows/amd64", "windows/386", "windows/arm64",
	} {
		goos, arch, _ := strings.Cut(platform, "/")
		want := "pulsitor-lan-agent-" + goos + "-" + arch
		if goos == "windows" {
			want += ".exe"
		}
		if got, err := releaseAsset(goos, arch); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", platform, got, err, want)
		}
	}
	if _, err := releaseAsset("freebsd", "amd64"); err == nil {
		t.Fatal("accepted a platform without a published binary")
	}
}

type releaseReply struct {
	status   int
	location string
	body     string
}

type releaseServer struct {
	t       *testing.T
	replies map[string]releaseReply
}

// Keep the real client and redirect policy but never contact GitHub.
func (s releaseServer) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.Method + " " + req.URL.String()
	reply, ok := s.replies[key]
	if !ok {
		s.t.Fatalf("unexpected request %s", key)
	}
	if _, ok := req.Context().Deadline(); !ok {
		s.t.Fatal("release request has no deadline")
	}
	header := make(http.Header)
	if reply.location != "" {
		header.Set("Location", reply.location)
	}
	return &http.Response{
		Request:    req,
		StatusCode: reply.status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(reply.body)),
	}, nil
}

const (
	lookupRequest = "HEAD " + releasesURL + "/latest"
	tagURL        = releasesURL + "/tag/v1.10.0"
	assetRequest  = "GET " + releasesURL + "/download/v1.10.0/"
)

func TestDownloadPinsAndVerifiesRelease(t *testing.T) {
	const cdn = "https://release-assets.githubusercontent.com/download?signature=example"
	const content = "new binary"
	name, _ := releaseAsset(runtime.GOOS, runtime.GOARCH)
	sums := fmt.Sprintf("%064x  install.sh\n%X *%s\r\n", 0, sha256.Sum256([]byte(content)), name)
	server := releaseServer{t, map[string]releaseReply{
		lookupRequest:               {status: 302, location: tagURL},
		assetRequest + "SHA256SUMS": {status: 200, body: sums},
		assetRequest + name:         {status: 302, location: cdn},
		"GET " + cdn:                {status: 200, body: content},
	}}

	for _, current := range []string{"v1.9.9", "dev"} {
		dir := t.TempDir()
		path, tag, err := downloadRelease(t.Context(), current, dir, server)
		if err != nil || path != filepath.Join(dir, name) || tag != "v1.10.0" {
			t.Fatalf("download from %s: %q, %q, %v", current, path, tag, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Fatalf("staged binary: %q, %v", got, err)
		}
		if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
			t.Fatalf("expected an executable: %v, %v", info, err)
		}
		if _, _, err := downloadRelease(t.Context(), current, dir, server); !errors.Is(err, os.ErrExist) {
			t.Fatalf("existing file was not protected: %v", err)
		}
	}
}

func TestDownloadSkipsInstalledAndOlderReleases(t *testing.T) {
	server := releaseServer{t, map[string]releaseReply{
		lookupRequest: {status: 302, location: tagURL},
	}}
	for _, current := range []string{"v1.10.0", "v1.10.1", "v2.0.0"} {
		path, tag, err := downloadRelease(t.Context(), current, t.TempDir(), server)
		if err != nil || path != "" || tag != "v1.10.0" {
			t.Fatalf("download from %s: %q, %q, %v", current, path, tag, err)
		}
	}
	if _, _, err := downloadRelease(t.Context(), "unknown", t.TempDir(), server); err == nil {
		t.Fatal("attempted to update an unrecognised installed version")
	}
}

func TestDownloadRejectsUntrustedRelease(t *testing.T) {
	for _, location := range []string{
		"http://github.com/pulsitor/pulsitor-lan-agent/releases/tag/v1.2.3",
		"https://github.com/other/repo/releases/tag/v1.2.3",
		tagURL + "-rc1", tagURL + "/other", tagURL + "?test", tagURL + "0", releasesURL + "/tag/dev",
	} {
		server := releaseServer{t, map[string]releaseReply{
			lookupRequest: {status: 302, location: location},
		}}
		if _, _, err := downloadRelease(t.Context(), "v1.0.0", t.TempDir(), server); err == nil {
			t.Errorf("accepted %q", location)
		}
	}
}

func TestDownloadRejectsInvalidAssets(t *testing.T) {
	name, _ := releaseAsset(runtime.GOOS, runtime.GOARCH)
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte("binary")), name)
	valid := releaseReply{status: 200, body: sum}
	for _, tc := range []struct {
		name   string
		sums   releaseReply
		binary releaseReply
	}{
		{"missing entry", releaseReply{status: 200, body: strings.ReplaceAll(sum, name, name+".bak")}, releaseReply{}},
		{"duplicate entry", releaseReply{status: 200, body: sum + sum}, releaseReply{}},
		{"invalid digest", releaseReply{status: 200, body: "bad  " + name}, releaseReply{}},
		{"large manifest", releaseReply{status: 200, body: sum + strings.Repeat(" ", maxSumsSize)}, releaseReply{}},
		{"HTTP error", valid, releaseReply{status: 404}},
		{"mismatch", valid, releaseReply{status: 200, body: "replaced"}},
		{"empty asset", valid, releaseReply{status: 200}},
		{"downgrade", valid, releaseReply{status: 302, location: "http://objects.githubusercontent.com/asset"}},
		{"unexpected host", valid, releaseReply{status: 302, location: "https://example.org/asset"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			server := releaseServer{t, map[string]releaseReply{
				lookupRequest:               {status: 302, location: tagURL},
				assetRequest + "SHA256SUMS": tc.sums,
			}}
			if tc.binary.status != 0 {
				server.replies[assetRequest+name] = tc.binary
			}
			if path, _, err := downloadRelease(t.Context(), "v1.0.0", dir, server); err == nil || path != "" {
				t.Fatalf("unexpected download: %q, %v", path, err)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatalf("unexpected staged files: %v, %v", files, err)
			}
		})
	}
}
