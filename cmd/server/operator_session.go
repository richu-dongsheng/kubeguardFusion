package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/connection"
)

const (
	operatorCookie = "__Secure-kgf_connection"
	operatorPath   = "/api/v1/connections"
	handoffTTL     = 2 * time.Minute
	sessionTTL     = 12 * time.Hour
)

type operatorSession struct {
	host string
	id   string
	key  []byte
	root string
}

func newOperatorSession(root, host, id, token string) operatorSession {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("connection-browser-v1:" + id))
	return operatorSession{host: host, id: id, key: mac.Sum(nil), root: root}
}

func loopbackHost(host string) bool {
	name, port, err := net.SplitHostPort(host)
	ip := net.ParseIP(name)
	number, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && ip != nil && ip.IsLoopback() && portErr == nil && number > 0
}

func handoffName(id, proof string) string {
	digest := sha256.Sum256([]byte(proof))
	return "browser-" + id + "-" + hex.EncodeToString(digest[:])
}

// The launcher can create a handoff only in the current user's protected
// registry. The browser receives the proof in a form POST, never in a URL.
func prepareBrowser(reg *connection.Registry, address, id string) (string, error) {
	target, err := url.Parse(address)
	if err != nil || !launchIDPattern.MatchString(id) || !loopbackHost(target.Host) || address != "http://"+target.Host {
		return "", errors.New("BROWSER_HANDOFF_TARGET_INVALID")
	}
	entries, err := os.ReadDir(reg.Root())
	if err != nil {
		return "", connection.ErrStorage
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "browser-") || !(strings.HasSuffix(entry.Name(), ".html") || strings.HasSuffix(entry.Name(), ".handoff")) {
			continue
		}
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) >= handoffTTL {
			_ = os.Remove(filepath.Join(reg.Root(), entry.Name()))
		}
	}
	proof, pageID := connection.NewID()+connection.NewID(), connection.NewID()
	path := filepath.Join(reg.Root(), "browser-"+pageID+".html")
	ticket := filepath.Join(reg.Root(), handoffName(id, proof)+".handoff")
	if err := os.WriteFile(ticket, []byte(pageID), 0600); err != nil {
		return "", connection.ErrStorage
	}
	endpoint := address + operatorPath + "/session"
	page := fmt.Sprintf(`<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; form-action %s">
<title>KubeGuard Fusion Live</title><form method="post" action="%s">
<input type="hidden" name="proof" value="%s"><button>Open KubeGuard Fusion Live</button></form>
<script>document.forms[0].submit()</script>`, address, endpoint, proof)
	if err := os.WriteFile(path, []byte(page), 0600); err != nil {
		_ = os.Remove(ticket)
		return "", connection.ErrStorage
	}
	return path, nil
}

func (s operatorSession) localRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback() && r.Host == s.host && loopbackHost(s.host)
}

func (s operatorSession) bootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !s.localRequest(r) || r.Header.Get("Origin") != "null" ||
		r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document" ||
		r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		connectionError(w, 403, "OPERATOR_ORIGIN_REJECTED")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256)
	if r.ParseForm() != nil || len(r.PostForm) != 1 || len(r.PostForm["proof"]) != 1 || !s.consume(r.PostForm.Get("proof")) {
		connectionError(w, 401, "OPERATOR_HANDOFF_INVALID")
		return
	}
	expires := time.Now().Add(sessionTTL)
	value := strconv.FormatInt(expires.Unix(), 10) + "." + connection.NewID()
	http.SetCookie(w, &http.Cookie{
		Name: operatorCookie, Value: value + "." + s.sign(value), Path: operatorPath,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expires,
	})
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

func (s operatorSession) consume(proof string) bool {
	if len(proof) != 64 || !launchIDPattern.MatchString(proof[:32]) || !launchIDPattern.MatchString(proof[32:]) {
		return false
	}
	path := filepath.Join(s.root, handoffName(s.id, proof)+".handoff")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	pageID, err := os.ReadFile(path)
	if err != nil || os.Remove(path) != nil || !launchIDPattern.Match(pageID) {
		return false
	}
	_ = os.Remove(filepath.Join(s.root, "browser-"+string(pageID)+".html"))
	age := time.Since(info.ModTime())
	return age >= 0 && age < handoffTTL
}

func (s operatorSession) sign(value string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s operatorSession) authorize(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		origin := r.Header.Get("Origin")
		if !s.localRequest(r) || r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
			r.Header.Get("X-KGF-Connection-Request") != "settings" ||
			(r.Method != http.MethodGet && origin == "") || (origin != "" && origin != scheme+r.Host) {
			connectionError(w, 403, "OPERATOR_ORIGIN_REJECTED")
			return
		}
		cookie, err := r.Cookie(operatorCookie)
		if err != nil || !s.valid(cookie.Value, time.Now()) {
			connectionError(w, 401, "OPERATOR_UNAUTHORIZED")
			return
		}
		next(w, r)
	}
}

func (s operatorSession) valid(cookie string, now time.Time) bool {
	expiration, signedNonce, ok := strings.Cut(cookie, ".")
	if !ok {
		return false
	}
	nonce, signature, ok := strings.Cut(signedNonce, ".")
	expires, err := strconv.ParseInt(expiration, 10, 64)
	return ok && err == nil && expires > now.Unix() && launchIDPattern.MatchString(nonce) &&
		hmac.Equal([]byte(signature), []byte(s.sign(expiration+"."+nonce)))
}
