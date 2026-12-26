package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/demo"
	"github.com/vikramwish/deadbolt/internal/hooks"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/policy"
	"github.com/vikramwish/deadbolt/internal/vault"
)

//go:embed static/*
var staticFS embed.FS

// ServerOptions configures the local loopback forensics workbench.
type ServerOptions struct {
	Home     string
	RepoRoot string
	DemoMode bool
	Port     int
}

// Server wraps the local HTTP mux and session CSRF token.
type Server struct {
	opts     ServerOptions
	token    string
	listener net.Listener
	httpSrv  *http.Server
}

// NewServer binds exclusively to 127.0.0.1 and configures CSP + Host + token guards.
func NewServer(opts ServerOptions) (*Server, error) {
	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(tokBytes)

	addr := fmt.Sprintf("127.0.0.1:%d", opts.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("bind %s: %w", addr, err)
	}

	s := &Server{
		opts:     opts,
		token:    token,
		listener: ln,
	}

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	fileServer := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !s.validHost(r.Host) {
			http.Error(w, "invalid host header", http.StatusForbidden)
			return
		}
		applySecurityHeaders(w)
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			raw, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.Error(w, "missing ui asset", http.StatusInternalServerError)
				return
			}
			// Inject per-session API token into meta tag for same-origin POST calls.
			page := strings.Replace(string(raw), "__DEADBOLT_TOKEN__", s.token, 1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(page))
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/check", s.handleCheck)
	mux.HandleFunc("/api/ledger/verify", s.handleLedgerVerify)
	mux.HandleFunc("/api/snapshot/", s.handleSnapshotDetail)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s, nil
}

// URL returns the loopback URL of the running server.
func (s *Server) URL() string {
	return "http://" + s.listener.Addr().String()
}

// Token returns the session token required for POST endpoints.
func (s *Server) Token() string {
	return s.token
}

// Serve accepts connections until Close is called.
func (s *Server) Serve() error {
	return s.httpSrv.Serve(s.listener)
}

// Close shuts down the HTTP server.
func (s *Server) Close() error {
	return s.httpSrv.Close()
}

func (s *Server) validHost(host string) bool {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	return h == "127.0.0.1" || h == "localhost"
}

func (s *Server) validToken(r *http.Request) bool {
	got := r.Header.Get("X-Deadbolt-Token")
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func applySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	applySecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) buildState() (demo.WorkbenchState, error) {
	if s.opts.DemoMode {
		return demo.BuildState(), nil
	}
	return LoadLiveState(s.opts.Home, s.opts.RepoRoot)
}

// LoadLiveState collects real vault, ledger, seal, and remote baseline state for repoRoot.
func LoadLiveState(home, repoRoot string) (demo.WorkbenchState, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	pol, err := config.Load(filepath.Join(absRoot, config.PolicyFile), absRoot)
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	lstore, err := ledger.Open(home, pol.RepoID, kr)
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	entries, err := lstore.Read()
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	verifyRep, err := lstore.Verify()
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	v, err := vault.Open(home, pol, kr)
	if err != nil {
		return demo.WorkbenchState{}, err
	}
	snaps, snapIssues, err := v.ListWithIssues()
	if err != nil {
		return demo.WorkbenchState{}, err
	}

	var sealRep *integrity.SealReport
	sealFiles := []demo.SealFileView{}
	manifest, merr := integrity.LoadSeal(home, pol.RepoID)
	if merr != nil {
		sealRep = &integrity.SealReport{
			Valid:     false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Modified:  []integrity.ModifiedFile{},
			Missing:   []string{},
			Added:     []string{},
			Reason:    fmt.Sprintf("seal manifest unreadable: %v", merr),
		}
	} else if manifest != nil {
		rep, rerr := integrity.VerifySeal(home, absRoot, pol, kr)
		if rerr != nil {
			sealRep = &integrity.SealReport{
				Valid:     false,
				CheckedAt: time.Now().UTC().Format(time.RFC3339),
				Modified:  []integrity.ModifiedFile{},
				Missing:   []string{},
				Added:     []string{},
				Reason:    fmt.Sprintf("seal verification error: %v", rerr),
			}
		} else {
			sealRep = &rep
			modMap := map[string]integrity.ModifiedFile{}
			for _, m := range rep.Modified {
				modMap[m.Path] = m
			}
			missMap := map[string]bool{}
			for _, p := range rep.Missing {
				missMap[p] = true
			}
			for _, f := range manifest.Files {
				fv := demo.SealFileView{Path: f.Path, Status: "VERIFIED", Expected: f.SHA256, Actual: f.SHA256, Size: f.Size}
				if missMap[f.Path] {
					fv.Status = "MISSING"
					fv.Actual = ""
				} else if m, ok := modMap[f.Path]; ok {
					fv.Status = "MODIFIED"
					fv.Actual = m.Actual
				}
				sealFiles = append(sealFiles, fv)
			}
			for _, p := range rep.Added {
				sealFiles = append(sealFiles, demo.SealFileView{Path: p, Status: "ADDED"})
			}
		}
	}

	remotes := []integrity.RemoteReport{}
	recs, rerr := integrity.LoadRemoteRecords(home, pol.RepoID)
	if rerr != nil {
		remotes = append(remotes, integrity.RemoteReport{
			Remote:    "remotes.json",
			Branch:    "all",
			Status:    integrity.RemoteHistoryRewrite,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Detail:    fmt.Sprintf("remote baseline file unreadable: %v", rerr),
		})
	} else {
		for _, rec := range recs {
			status := integrity.RemoteRecorded
			detail := "pinned signed head baseline (signature verified; run remote-check to compare against tracking ref)"
			if !integrity.VerifyRemoteRecord(rec, kr) {
				status = integrity.RemoteHistoryRewrite
				detail = "stored remote baseline key_id or Ed25519 signature invalid (vault tampered)"
			}
			remotes = append(remotes, integrity.RemoteReport{
				Remote:      strings.Split(rec.Ref, "/")[0],
				Branch:      strings.TrimPrefix(rec.Ref, strings.Split(rec.Ref, "/")[0]+"/"),
				Status:      status,
				PreviousSHA: rec.CommitSHA,
				CurrentSHA:  rec.CommitSHA,
				CheckedAt:   rec.RecordedAt,
				Detail:      detail,
			})
		}
	}

	// Surface corrupted/missing-blob snapshots in ledger_verify if otherwise intact.
	if len(snapIssues) > 0 && verifyRep.Valid {
		verifyRep.Valid = false
		verifyRep.Reason = fmt.Sprintf("%d corrupted or incomplete snapshot(s): %s", len(snapIssues), snapIssues[0])
	}

	hookJSON, _ := json.MarshalIndent(map[string]any{"hooks": hooks.BuildAgentSettingsSnippet("deadbolt")}, "", "  ")
	return demo.WorkbenchState{
		DemoMode:     false,
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		RepoName:     filepath.Base(absRoot),
		RepoID:       pol.RepoID,
		KeyID:        kr.KeyID,
		Mode:         pol.Mode,
		LedgerVerify: verifyRep,
		Entries:      entries,
		Snapshots:    snaps,
		Seal:         sealRep,
		SealFiles:    sealFiles,
		Remotes:      remotes,
		Rules:        policy.Catalog(),
		Policy:       pol,
		HookSnippet:  string(hookJSON),
	}, nil
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if !s.validHost(r.Host) {
		http.Error(w, "invalid host header", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := s.buildState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	if !s.validHost(r.Host) || !s.validToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Command    string `json:"command"`
		FilePath   string `json:"file_path"`
		OldContent string `json:"old_content"`
		NewContent string `json:"new_content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	pol := config.Default(s.opts.RepoRoot)
	if !s.opts.DemoMode && s.opts.RepoRoot != "" {
		loaded, err := config.Load(filepath.Join(s.opts.RepoRoot, config.PolicyFile), s.opts.RepoRoot)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy load failed: " + err.Error()})
			return
		}
		pol = loaded
	}
	eng := policy.NewForRepo(pol, s.opts.RepoRoot)
	var res policy.Result
	if req.FilePath != "" {
		res = eng.EvaluateEdit(req.FilePath, req.OldContent, req.NewContent)
	} else {
		res = eng.EvaluateCommand(req.Command)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLedgerVerify(w http.ResponseWriter, r *http.Request) {
	if !s.validHost(r.Host) || !s.validToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := s.buildState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st.LedgerVerify)
}

func (s *Server) handleSnapshotDetail(w http.ResponseWriter, r *http.Request) {
	if !s.validHost(r.Host) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/snapshot/")
	if id == "" || strings.ContainsAny(id, `/\`) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid snapshot id"})
		return
	}
	st, err := s.buildState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	for _, sn := range st.Snapshots {
		if sn.ID == id {
			writeJSON(w, http.StatusOK, sn)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "snapshot not found"})
}

// ExportHTML bundles the workbench UI, CSS, JS, and serialized state into a single offline HTML file.
func ExportHTML(outPath string, state demo.WorkbenchState) error {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}
	indexHTML, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		return err
	}
	stylesCSS, err := fs.ReadFile(sub, "styles.css")
	if err != nil {
		return err
	}
	appJS, err := fs.ReadFile(sub, "app.js")
	if err != nil {
		return err
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return err
	}
	// Safely escape closing script tag sequence inside embedded JSON.
	safeJSON := strings.ReplaceAll(string(stateJSON), "</", `<\/`)

	page := string(indexHTML)
	page = strings.Replace(page, "__DEADBOLT_TOKEN__", "", 1)
	page = strings.Replace(page, `<link rel="stylesheet" href="styles.css">`, "<style>\n"+string(stylesCSS)+"\n</style>", 1)
	bootstrap := "<script>window.__DEADBOLT_STATIC_STATE__ = " + safeJSON + ";</script>\n<script>\n" + string(appJS) + "\n</script>"
	page = strings.Replace(page, `<script src="app.js"></script>`, bootstrap, 1)

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outPath, []byte(page), 0o644)
}
