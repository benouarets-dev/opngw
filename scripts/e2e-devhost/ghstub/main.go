// A lab stand-in for GitHub (scripts/e2e-devhost.sh step monorepo, scripts/e2e-tst/m18-monorepo.sh):
// a Git server for one organization's repositories and the few REST calls opngw's push path makes
// (ADR-0058, ADR-0059). Nothing else of GitHub is imitated.
//
// Plain HTTP on :8080 (the control plane's [hosting] github_api and github_web, and git push):
//
//	POST /app-manifests/{code}/conversions    the GitHub App's credentials (a new RSA key)
//	POST /login/oauth/access_token            a user token for the installing person
//	GET  /user/installations                  the one installation, account $GHSTUB_ACCOUNT
//	POST /app/installations/{id}/access_tokens an installation token (the app's RS256 JWT checked)
//	GET  /installation/repositories           the repositories under /srv/git
//	GET  /repos/{owner}/{repo}/contents/{path} a file at ?ref= (raw), with an installation token
//	GET  /repos/{owner}/{repo}/commits/{ref} the commit of a branch (application/vnd.github.sha)
//	/{owner}/{repo}.git/…                     Git smart HTTP (git http-backend, push enabled)
//	GET  /_e2e/requests                       how often each call was made (for the test)
//
// HTTPS on :443 with the certificate in $GHSTUB_TLS_DIR (github.com, signed by a lab CA the
// installation's BuildKit trusts): Git smart HTTP only, read-only, as BuildKit clones
// https://github.com/<owner>/<repo>.git.
//
// The webhook secret the app gets comes from $GHSTUB_WEBHOOK_SECRET_FILE (the test signs push
// events with it); no secret is ever logged.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	appID          = 4242
	installationID = 4243
	gitRoot        = "/srv/git"
)

type stub struct {
	mu            sync.Mutex
	key           *rsa.PrivateKey
	clientSecret  string
	webhookSecret string
	userTokens    map[string]bool
	installTokens map[string]bool
	counts        map[string]int
	account       string
}

func main() {
	secret, err := os.ReadFile(os.Getenv("GHSTUB_WEBHOOK_SECRET_FILE"))
	if err != nil || len(strings.TrimSpace(string(secret))) < 16 {
		log.Fatal("ghstub: GHSTUB_WEBHOOK_SECRET_FILE must hold a secret of at least 16 characters")
	}
	s := &stub{
		webhookSecret: strings.TrimSpace(string(secret)),
		userTokens:    map[string]bool{},
		installTokens: map[string]bool{},
		counts:        map[string]int{},
		account:       envOr("GHSTUB_ACCOUNT", "e2e"),
	}
	// The app's key and client secret outlive a restart (the control plane keeps them).
	if s.key, s.clientSecret, err = appCredentials(filepath.Join(gitRoot, ".ghstub")); err != nil {
		log.Fatal(err)
	}
	for _, repo := range strings.Fields(envOr("GHSTUB_REPOSITORIES", "e2e/monorepo")) {
		must(initRepository(repo))
	}

	api := http.NewServeMux()
	api.HandleFunc("POST /app-manifests/{code}/conversions", s.conversion)
	api.HandleFunc("POST /login/oauth/access_token", s.userToken)
	api.HandleFunc("GET /user/installations", s.installations)
	api.HandleFunc("POST /app/installations/{id}/access_tokens", s.installationToken)
	api.HandleFunc("GET /installation/repositories", s.repositories)
	api.HandleFunc("GET /repos/{owner}/{repo}/contents/{path...}", s.contents)
	api.HandleFunc("GET /repos/{owner}/{repo}/commits/{ref...}", s.commit)
	api.HandleFunc("GET /_e2e/requests", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		reply(w, http.StatusOK, s.counts)
	})
	api.Handle("/", gitHandler(true))
	go func() {
		dir := os.Getenv("GHSTUB_TLS_DIR")
		if dir == "" {
			return
		}
		srv := &http.Server{Addr: ":443", Handler: s.counted("git-https", gitHandler(false)), ReadHeaderTimeout: 10 * time.Second}
		log.Print("ghstub: Git over HTTPS on :443")
		log.Fatal(srv.ListenAndServeTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")))
	}()
	srv := &http.Server{Addr: ":8080", Handler: s.logged(api), ReadHeaderTimeout: 10 * time.Second}
	log.Print("ghstub: API, web and Git on :8080")
	log.Fatal(srv.ListenAndServe())
}

// appCredentials loads the app's RSA key and client secret from dir, or makes and stores them.
func appCredentials(dir string) (*rsa.PrivateKey, string, error) {
	keyFile, secretFile := filepath.Join(dir, "app.pem"), filepath.Join(dir, "client-secret")
	if pemBytes, err := os.ReadFile(keyFile); err == nil {
		block, _ := pem.Decode(pemBytes)
		secret, err2 := os.ReadFile(secretFile)
		if block != nil && err2 == nil {
			key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			return key, strings.TrimSpace(string(secret)), err
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	secret := token("ghcs_")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	der := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(keyFile, der, 0o600); err != nil {
		return nil, "", err
	}
	return key, secret, os.WriteFile(secretFile, []byte(secret), 0o600)
}

// initRepository creates the bare repository owner/name.git once.
func initRepository(repo string) error {
	dir := filepath.Join(gitRoot, repo+".git")
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err == nil {
		return nil
	}
	for _, args := range [][]string{
		{"init", "-q", "--bare", "-b", "main", dir},
		{"-C", dir, "config", "http.receivepack", "true"},
		{"-C", dir, "config", "uploadpack.allowAnySHA1InWant", "true"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("git %v: %v: %s", args, err, out)
		}
	}
	return nil
}

// gitHandler runs git http-backend; pushes only where allowed (plain HTTP inside the lab).
func gitHandler(push bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receive := strings.HasSuffix(r.URL.Path, "/git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack"
		if receive && !push {
			http.Error(w, "read-only", http.StatusForbidden)
			return
		}
		env := []string{"GIT_PROJECT_ROOT=" + gitRoot, "GIT_HTTP_EXPORT_ALL=1"}
		if receive {
			// http-backend accepts pushes only from an authenticated user.
			env = append(env, "REMOTE_USER=e2e")
		}
		(&cgi.Handler{Path: "/usr/bin/git", Args: []string{"http-backend"}, Env: env}).ServeHTTP(w, r)
	})
}

func (s *stub) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.count(r.Method + " " + route(r.URL.Path))
		next.ServeHTTP(w, r)
	})
}

func (s *stub) counted(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.count(name)
		next.ServeHTTP(w, r)
	})
}

var numbers = regexp.MustCompile(`/[0-9]+(/|$)`)

// route names a call without its variable parts (for the counts).
func route(path string) string {
	switch {
	case strings.HasPrefix(path, "/repos/"):
		return "/repos/{owner}/{repo}/contents"
	case strings.HasPrefix(path, "/app-manifests/"):
		return "/app-manifests/{code}/conversions"
	case strings.Contains(path, ".git/"):
		return "git"
	}
	return numbers.ReplaceAllString(path, "/{id}$1")
}

func (s *stub) count(name string) {
	s.mu.Lock()
	s.counts[name]++
	s.mu.Unlock()
}

func (s *stub) conversion(w http.ResponseWriter, _ *http.Request) {
	der := x509.MarshalPKCS1PrivateKey(s.key)
	reply(w, http.StatusCreated, map[string]any{
		"id": appID, "slug": "opngw-e2e", "html_url": "https://github.com/apps/opngw-e2e",
		"client_id": "Iv1.e2e", "client_secret": s.clientSecret, "webhook_secret": s.webhookSecret,
		"pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})),
	})
}

func (s *stub) userToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		Code         string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ClientSecret != s.clientSecret || in.Code == "" {
		reply(w, http.StatusOK, map[string]any{"error": "bad_verification_code", "error_description": "the code is wrong"})
		return
	}
	t := token("ghu_")
	s.mu.Lock()
	s.userTokens[t] = true
	s.mu.Unlock()
	reply(w, http.StatusOK, map[string]any{"access_token": t, "token_type": "bearer"})
}

func (s *stub) bearer(r *http.Request, tokens map[string]bool) bool {
	t, ok := strings.CutPrefix(r.Header.Get("authorization"), "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	return ok && tokens[t]
}

func (s *stub) installations(w http.ResponseWriter, r *http.Request) {
	if !s.bearer(r, s.userTokens) {
		reply(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	reply(w, http.StatusOK, map[string]any{"total_count": 1, "installations": []any{
		map[string]any{"id": installationID, "app_id": appID, "account": map[string]any{"login": s.account}},
	}})
}

// installationToken checks the app's JWT (RS256 with the key of the conversion, iss = app id).
func (s *stub) installationToken(w http.ResponseWriter, r *http.Request) {
	jwt, _ := strings.CutPrefix(r.Header.Get("authorization"), "Bearer ")
	if err := s.verifyAppJWT(jwt); err != nil {
		reply(w, http.StatusUnauthorized, map[string]any{"message": "A JSON web token could not be decoded: " + err.Error()})
		return
	}
	if r.PathValue("id") != strconv.Itoa(installationID) {
		reply(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	t := token("ghs_")
	s.mu.Lock()
	s.installTokens[t] = true
	s.mu.Unlock()
	reply(w, http.StatusCreated, map[string]any{"token": t, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
}

func (s *stub) verifyAppJWT(jwt string) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return fmt.Errorf("not a JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&s.key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims struct {
		Iss string `json:"iss"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return err
	}
	if claims.Iss != strconv.Itoa(appID) || claims.Exp < time.Now().Unix() {
		return fmt.Errorf("issuer or expiry")
	}
	return nil
}

func (s *stub) repositories(w http.ResponseWriter, r *http.Request) {
	if !s.bearer(r, s.installTokens) {
		reply(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	var list []any
	matches, _ := filepath.Glob(filepath.Join(gitRoot, "*", "*.git"))
	for _, m := range matches {
		rel, _ := filepath.Rel(gitRoot, m)
		name := strings.TrimSuffix(rel, ".git")
		list = append(list, map[string]any{"full_name": name, "html_url": "https://github.com/" + name,
			"default_branch": "main", "private": true})
	}
	reply(w, http.StatusOK, map[string]any{"total_count": len(list), "repositories": list})
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// contents answers a file of a branch raw (application/vnd.github.raw+json), 404 when missing.
func (s *stub) contents(w http.ResponseWriter, r *http.Request) {
	if !s.bearer(r, s.installTokens) {
		reply(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	owner, repo, path := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("path")
	ref := r.URL.Query().Get("ref")
	if ref == "" {
		ref = "main"
	}
	if !safeName.MatchString(owner) || !safeName.MatchString(repo) || strings.Contains(path, "..") ||
		strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") {
		reply(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
		return
	}
	dir := filepath.Join(gitRoot, owner, repo+".git")
	out, err := exec.Command("git", "-C", dir, "show", ref+":"+path).Output()
	if err != nil {
		reply(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	w.Header().Set("content-type", "application/vnd.github.raw+json")
	_, _ = w.Write(out)
}

// commit answers the SHA of a branch or commit as plain text (application/vnd.github.sha), 404
// when unknown; deployments are pinned to it (opngw ADR-0054 addendum 2026-12-08).
func (s *stub) commit(w http.ResponseWriter, r *http.Request) {
	if !s.bearer(r, s.installTokens) {
		reply(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	owner, repo, ref := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("ref")
	if !safeName.MatchString(owner) || !safeName.MatchString(repo) || ref == "" ||
		strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") {
		reply(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
		return
	}
	dir := filepath.Join(gitRoot, owner, repo+".git")
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}").Output()
	if err != nil {
		reply(w, http.StatusNotFound, map[string]any{"message": "No commit found for SHA: " + ref})
		return
	}
	w.Header().Set("content-type", "application/vnd.github.sha")
	_, _ = w.Write([]byte(strings.TrimSpace(string(out))))
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func token(prefix string) string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
