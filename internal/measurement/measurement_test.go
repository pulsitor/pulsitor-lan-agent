package measurement

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func taskFor(url string) Task {
	return Task{RunID: "11111111-1111-4111-8111-111111111111", Kind: "http", URL: url, TimeoutSeconds: 2, ExpiresAt: time.Now().Add(time.Minute), Method: "GET", AuthType: "none", BodyLimit: BodyLimit}
}

func TestHTTPFactsAndBodyOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503); w.Write([]byte{0xff, 0x00, 'x'}) }))
	defer server.Close()
	task := taskFor(server.URL)
	result := Execute(context.Background(), task)
	if result.Error != "" || result.StatusCode == nil || *result.StatusCode != 503 || result.BodyBase64 != nil {
		t.Fatalf("facts: %+v", result)
	}
	task.CaptureBody = true
	result = Execute(context.Background(), task)
	decoded, err := base64.StdEncoding.DecodeString(*result.BodyBase64)
	if err != nil || string(decoded) != string([]byte{0xff, 0, 'x'}) {
		t.Fatalf("binary body changed: %x, %v", decoded, err)
	}
}

func TestBodyLimitAndEmptyBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/empty" {
			fmt.Fprint(w, "12345")
		}
	}))
	defer server.Close()
	task := taskFor(server.URL)
	task.CaptureBody = true
	task.BodyLimit = 4
	result := Execute(context.Background(), task)
	if !result.BodyTruncated || *result.BodyBase64 != base64.StdEncoding.EncodeToString([]byte("1234")) {
		t.Fatalf("limit: %+v", result)
	}
	task.URL += "/empty"
	result = Execute(context.Background(), task)
	if result.BodyBase64 == nil || *result.BodyBase64 != "" || result.BodyTruncated {
		t.Fatalf("empty body: %+v", result)
	}
}

func TestTimeoutExpiredAndCancelled(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); <-r.Context().Done() }))
	defer server.Close()
	task := taskFor(server.URL)
	task.TimeoutSeconds = 1
	if result := Execute(context.Background(), task); result.Error != "timeout" {
		t.Fatalf("timeout: %+v", result)
	}
	task.ExpiresAt = time.Now().Add(-time.Second)
	if result := Execute(context.Background(), task); result.Error != "expired" || hits.Load() != 1 {
		t.Fatalf("expired task ran: %+v", result)
	}
	task.ExpiresAt = time.Now().Add(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if result := Execute(ctx, task); result.Error == "" {
		t.Fatal("cancelled task succeeded")
	}
}

func TestBasicAuthDoesNotLeakAcrossOrigins(t *testing.T) {
	var leaked string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "user" || password != "secret" {
			t.Error("missing basic auth")
		}
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()
	task := taskFor(source.URL)
	task.AuthType = "basic"
	task.Username = "user"
	task.Password = "secret"
	result := Execute(context.Background(), task)
	if result.Error != "" || leaked != "" {
		t.Fatalf("redirect leaked auth: %+v, %s", result, leaked)
	}
}

func TestDigestAuthenticationAgainstChallenge(t *testing.T) {
	hash := func(s string) string { sum := md5.Sum([]byte(s)); return hex.EncodeToString(sum[:]) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Digest realm="office", nonce="nonce", qop="auth", algorithm=MD5`)
			w.WriteHeader(401)
			return
		}
		fields := map[string]string{}
		for _, pair := range digestPair.FindAllStringSubmatch(r.Header.Get("Authorization"), -1) {
			value := pair[2]
			if value == "" {
				value = pair[3]
			}
			fields[pair[1]] = value
		}
		expected := hash(hash("user:office:secret") + ":nonce:00000001:" + fields["cnonce"] + ":auth:" + hash("GET:/health"))
		if fields["response"] != expected || fields["uri"] != "/health" {
			t.Errorf("invalid digest response")
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	task := taskFor(server.URL + "/health")
	task.AuthType = "digest"
	task.Username = "user"
	task.Password = "secret"
	result := Execute(context.Background(), task)
	if result.Error != "" || result.StatusCode == nil || *result.StatusCode != 200 {
		t.Fatalf("digest: %+v", result)
	}
}

func TestTLSMetadataAndHTTPVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("metadata probe sent HTTP") }))
	defer server.Close()
	task := taskFor(server.URL)
	task.Kind = "tls"
	result := Execute(context.Background(), task)
	if result.Error != "" || result.CertificateExpiresAt == nil || !result.CertificateExpiresAt.Equal(server.Certificate().NotAfter) {
		t.Fatalf("certificate: %+v", result)
	}
	task.Kind = "http"
	if result := Execute(context.Background(), task); result.Error == "" {
		t.Fatal("HTTP accepted an untrusted certificate")
	}
}

func TestTransportRetryDoesNotRepeatMutation(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer server.Close()
	task := taskFor(server.URL)
	task.Method = "POST"
	first := Batch(context.Background(), []Task{task}, nil)
	second := Batch(context.Background(), []Task{task}, first)
	if hits.Load() != 1 || second[0].RunID != first[0].RunID {
		t.Fatal("report retry repeated request")
	}
}

func TestInvalidTasks(t *testing.T) {
	for _, address := range []string{"file:///etc/passwd", "http://user:secret@localhost", "ftp://localhost"} {
		task := taskFor(address)
		if task.Validate() == nil {
			t.Fatalf("accepted %s", address)
		}
	}
	task := taskFor("http://localhost")
	task.BodyLimit = BodyLimit + 1
	if task.Validate() == nil {
		t.Fatal("accepted oversized capture")
	}
	if _, err := digestAuthorization(`Digest nonce="x", algorithm=unknown`, "GET", "/", "u", "p"); err == nil {
		t.Fatal("unsupported digest accepted")
	}
}

func TestDurationIncludesUncapturedRemainder(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "prefix")
		w.(http.Flusher).Flush()
		time.Sleep(80 * time.Millisecond)
		fmt.Fprint(w, "suffix")
	}))
	defer server.Close()
	task := taskFor(server.URL)
	task.CaptureBody = true
	task.BodyLimit = 1
	result := Execute(context.Background(), task)
	if !result.BodyTruncated || result.DurationMS < 70 || result.Error != "" {
		t.Fatalf("did not measure full transfer: %+v", result)
	}
}
