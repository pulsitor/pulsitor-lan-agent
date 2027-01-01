package measurement

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var digestPair = regexp.MustCompile(`([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))`)

// RFC 7616 request authentication. No monitoring policy lives here.
func digestAuthorization(challenge, method, uri, username, password string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "digest ") {
		return "", errors.New("missing digest challenge")
	}
	fields := map[string]string{}
	for _, match := range digestPair.FindAllStringSubmatch(challenge[7:], -1) {
		value := match[2]
		if value == "" {
			value = match[3]
		}
		value = strings.ReplaceAll(strings.ReplaceAll(value, `\"`, `"`), `\\`, `\`)
		fields[strings.ToLower(match[1])] = value
	}
	if fields["nonce"] == "" {
		return "", errors.New("missing digest nonce")
	}
	algorithm := fields["algorithm"]
	if algorithm == "" {
		algorithm = "MD5"
	}
	base := strings.TrimSuffix(strings.ToUpper(algorithm), "-SESS")
	hash := func(value string) string {
		switch base {
		case "MD5":
			sum := md5.Sum([]byte(value))
			return hex.EncodeToString(sum[:])
		case "SHA-256":
			sum := sha256.Sum256([]byte(value))
			return hex.EncodeToString(sum[:])
		default:
			sum := sha512.Sum512_256([]byte(value))
			return hex.EncodeToString(sum[:])
		}
	}
	if base != "MD5" && base != "SHA-256" && base != "SHA-512-256" {
		return "", errors.New("unsupported digest algorithm")
	}
	qop := ""
	if fields["qop"] != "" {
		for _, option := range strings.Split(fields["qop"], ",") {
			if strings.TrimSpace(option) == "auth" {
				qop = "auth"
			}
		}
		if qop == "" {
			for _, option := range strings.Split(fields["qop"], ",") {
				if strings.TrimSpace(option) == "auth-int" {
					qop = "auth-int"
				}
			}
		}
		if qop == "" {
			return "", errors.New("unsupported digest qop")
		}
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	cnonce := hex.EncodeToString(nonceBytes)
	ha1 := hash(username + ":" + fields["realm"] + ":" + password)
	if strings.HasSuffix(strings.ToUpper(algorithm), "-SESS") {
		ha1 = hash(ha1 + ":" + fields["nonce"] + ":" + cnonce)
	}
	a2 := method + ":" + uri
	if qop == "auth-int" {
		a2 += ":" + hash("")
	}
	response := hash(ha1 + ":" + fields["nonce"] + ":" + hash(a2))
	if qop != "" {
		response = hash(ha1 + ":" + fields["nonce"] + ":00000001:" + cnonce + ":" + qop + ":" + hash(a2))
	}
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(s) + `"`
	}
	user := username
	if fields["userhash"] == "true" {
		user = hash(username + ":" + fields["realm"])
	}
	out := fmt.Sprintf("Digest username=%s, realm=%s, nonce=%s, uri=%s, response=%s, algorithm=%s", quote(user), quote(fields["realm"]), quote(fields["nonce"]), quote(uri), quote(response), algorithm)
	if fields["opaque"] != "" {
		out += ", opaque=" + quote(fields["opaque"])
	}
	if qop != "" {
		out += ", qop=" + qop + ", nc=00000001"
	}
	if qop != "" || strings.HasSuffix(strings.ToUpper(algorithm), "-SESS") {
		out += ", cnonce=" + quote(cnonce)
	}
	if fields["userhash"] == "true" {
		out += ", userhash=true"
	}
	return out, nil
}
