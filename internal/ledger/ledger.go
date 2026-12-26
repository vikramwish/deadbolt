package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
)

const (
	EventDecision = "DECISION"
	EventSnapshot = "SNAPSHOT"
	EventRestore  = "RESTORE"
	EventSeal     = "SEAL"
	EventVerify   = "VERIFY"
	EventDrift    = "DRIFT"
	EventBundle   = "BUNDLE"
	EventInstall  = "INSTALL"

	DecisionAllow = "ALLOW"
	DecisionAsk   = "ASK"
	DecisionDeny  = "DENY"
	DecisionInfo  = "INFO"
	DecisionFail  = "FAIL"

	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// Input carries event fields supplied by callers before chaining and signing.
type Input struct {
	EventType string
	Decision  string
	Tool      string
	RuleID    string
	Severity  string
	Summary   string
	Target    string
	Detail    string
}

// Entry is a single signed, hash-chained record in ledger.jsonl.
type Entry struct {
	Seq       int    `json:"seq"`
	Timestamp string `json:"timestamp"`
	RepoID    string `json:"repo_id"`
	EventType string `json:"event_type"`
	Decision  string `json:"decision"`
	Tool      string `json:"tool,omitempty"`
	RuleID    string `json:"rule_id,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Summary   string `json:"summary"`
	Target    string `json:"target,omitempty"`
	Detail    string `json:"detail,omitempty"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// VerifyReport summarizes cryptographic verification of the ledger chain.
type VerifyReport struct {
	Valid     bool   `json:"valid"`
	Count     int    `json:"count"`
	HeadHash  string `json:"head_hash"`
	BrokenSeq int    `json:"broken_seq,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Store manages append-only writes and verification of a repository ledger.
type Store struct {
	path       string
	lockPath   string
	anchorPath string
	repoID     string
	keyring    *crypto.Keyring
}

// HeadAnchor is a signed monotonic checkpoint of the ledger's highest observed sequence
// and head hash, stored separately from ledger.jsonl (and exportable off-vault) to detect
// full deletion or rollback truncation.
type HeadAnchor struct {
	RepoID     string `json:"repo_id"`
	Seq        int    `json:"seq"`
	HeadHash   string `json:"head_hash"`
	RecordedAt string `json:"recorded_at"`
	KeyID      string `json:"key_id"`
	Signature  string `json:"signature"`
}

var pathLocks sync.Map

func getMutex(key string) *sync.Mutex {
	m, _ := pathLocks.LoadOrStore(key, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// Open prepares the detached vault directory for a repository ledger.
func Open(home, repoID string, kr *crypto.Keyring) (*Store, error) {
	dir := config.VaultDir(home, repoID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault dir: %w", err)
	}
	return &Store{
		path:       filepath.Join(dir, "ledger.jsonl"),
		lockPath:   filepath.Join(dir, "ledger.lock"),
		anchorPath: filepath.Join(dir, "ledger.head"),
		repoID:     repoID,
		keyring:    kr,
	}, nil
}

// Path returns the filesystem path of ledger.jsonl.
func (s *Store) Path() string { return s.path }

// ComputeHash derives the canonical SHA-256 hash linking prevHash and entry payload.
func ComputeHash(e Entry) string {
	payload := struct {
		Seq       int    `json:"seq"`
		Timestamp string `json:"timestamp"`
		RepoID    string `json:"repo_id"`
		EventType string `json:"event_type"`
		Decision  string `json:"decision"`
		Tool      string `json:"tool,omitempty"`
		RuleID    string `json:"rule_id,omitempty"`
		Severity  string `json:"severity,omitempty"`
		Summary   string `json:"summary"`
		Target    string `json:"target,omitempty"`
		Detail    string `json:"detail,omitempty"`
		PrevHash  string `json:"prev_hash"`
		KeyID     string `json:"key_id"`
	}{
		Seq:       e.Seq,
		Timestamp: e.Timestamp,
		RepoID:    e.RepoID,
		EventType: e.EventType,
		Decision:  e.Decision,
		Tool:      e.Tool,
		RuleID:    e.RuleID,
		Severity:  e.Severity,
		Summary:   e.Summary,
		Target:    e.Target,
		Detail:    e.Detail,
		PrevHash:  e.PrevHash,
		KeyID:     e.KeyID,
	}
	raw, _ := json.Marshal(payload)
	h := sha256.New()
	_, _ = io.WriteString(h, e.PrevHash)
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write(raw)
	var sum [32]byte
	var hexOut [64]byte
	hex.Encode(hexOut[:], h.Sum(sum[:0]))
	return string(hexOut[:])
}

func (s *Store) withLock(fn func() error) error {
	mu := getMutex(s.lockPath)
	mu.Lock()
	defer mu.Unlock()

	lf, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer func() { _ = lf.Close() }()

	if err := lockFile(lf); err != nil {
		return fmt.Errorf("acquire lock: %w", err)
	}
	defer func() { _ = unlockFile(lf) }()

	return fn()
}

// Append chains, signs, and durably appends a new entry to ledger.jsonl in O(1) time
// using a single O_RDWR|O_APPEND file descriptor and a stack-allocated 4 KB tail buffer.
func (s *Store) Append(in Input) (Entry, error) {
	entries, err := s.AppendBatch([]Input{in})
	if err != nil {
		return Entry{}, err
	}
	return entries[0], nil
}

// AppendBatch chains, signs, and durably appends all inputs under one lock, one tail read,
// one buffered write, and one fsync — preserving identical per-entry hashes and Ed25519
// signatures while amortizing disk-flush latency across the batch.
func (s *Store) AppendBatch(inputs []Input) ([]Entry, error) {
	if len(inputs) == 0 {
		return []Entry{}, nil
	}
	out := make([]Entry, len(inputs))
	err := s.withLock(func() error {
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open ledger: %w", err)
		}
		prevSeq, prevHash, err := s.readTailFromFile(f)
		if err != nil {
			_ = f.Close()
			return err
		}

		var buf bytes.Buffer
		buf.Grow(len(inputs) * 512)
		now := time.Now().UTC().Format(time.RFC3339Nano)
		for i, in := range inputs {
			entry := Entry{
				Seq:       prevSeq + i + 1,
				Timestamp: now,
				RepoID:    s.repoID,
				EventType: in.EventType,
				Decision:  in.Decision,
				Tool:      in.Tool,
				RuleID:    in.RuleID,
				Severity:  in.Severity,
				Summary:   in.Summary,
				Target:    in.Target,
				Detail:    in.Detail,
				PrevHash:  prevHash,
				KeyID:     s.keyring.KeyID,
			}
			entry.EntryHash = ComputeHash(entry)
			entry.Signature = s.keyring.SignHex(entry.EntryHash)
			line, merr := json.Marshal(entry)
			if merr != nil {
				_ = f.Close()
				return fmt.Errorf("marshal entry: %w", merr)
			}
			buf.Write(line)
			buf.WriteByte('\n')
			out[i] = entry
			prevHash = entry.EntryHash
		}

		if _, err := f.Write(buf.Bytes()); err != nil {
			_ = f.Close()
			return fmt.Errorf("write ledger: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync ledger: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close ledger: %w", err)
		}
		last := out[len(out)-1]
		if err := s.writeAnchorUnlocked(last.Seq, last.EntryHash); err != nil {
			return fmt.Errorf("update ledger head anchor: %w", err)
		}
		return nil
	})
	return out, err
}

func (s *Store) anchorMessage(a HeadAnchor) string {
	return fmt.Sprintf("deadbolt-anchor:%s:%d:%s", a.RepoID, a.Seq, a.HeadHash)
}

func (s *Store) writeAnchorUnlocked(seq int, headHash string) error {
	a := HeadAnchor{
		RepoID:     s.repoID,
		Seq:        seq,
		HeadHash:   headHash,
		RecordedAt: time.Now().UTC().Format(time.RFC3339Nano),
		KeyID:      s.keyring.KeyID,
	}
	a.Signature = s.keyring.SignHex(s.anchorMessage(a))
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(s.anchorPath, append(raw, '\n'), 0o600)
}

// ExportAnchor writes a signed copy of the current verified ledger head anchor to outPath.
func (s *Store) ExportAnchor(outPath string) (HeadAnchor, error) {
	rep, err := s.Verify()
	if err != nil {
		return HeadAnchor{}, err
	}
	if !rep.Valid {
		return HeadAnchor{}, fmt.Errorf("refusing to export anchor from invalid ledger (broken seq %d: %s)", rep.BrokenSeq, rep.Reason)
	}
	a := HeadAnchor{
		RepoID:     s.repoID,
		Seq:        rep.Count,
		HeadHash:   rep.HeadHash,
		RecordedAt: time.Now().UTC().Format(time.RFC3339Nano),
		KeyID:      s.keyring.KeyID,
	}
	a.Signature = s.keyring.SignHex(s.anchorMessage(a))
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return HeadAnchor{}, err
	}
	if err := crypto.WriteFileAtomic(outPath, append(raw, '\n'), 0o644); err != nil {
		return HeadAnchor{}, err
	}
	return a, nil
}

// VerifyAnchorFile verifies a ledger against an external signed HeadAnchor JSON file,
// detecting deletion, truncation/rollback, and head-hash divergence.
func (s *Store) VerifyAnchorFile(anchorPath string) (VerifyReport, error) {
	raw, err := os.ReadFile(anchorPath)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("read anchor %s: %w", anchorPath, err)
	}
	var a HeadAnchor
	if err := json.Unmarshal(raw, &a); err != nil {
		return VerifyReport{}, fmt.Errorf("parse anchor %s: %w", anchorPath, err)
	}
	if a.RepoID != s.repoID {
		return VerifyReport{Valid: false, BrokenSeq: a.Seq, Reason: fmt.Sprintf("anchor repo_id mismatch: got %q want %q", a.RepoID, s.repoID)}, nil
	}
	if s.keyring == nil || a.KeyID != s.keyring.KeyID || !s.keyring.VerifyHex(s.anchorMessage(a), a.Signature) {
		return VerifyReport{Valid: false, BrokenSeq: a.Seq, Reason: "anchor key_id or Ed25519 signature invalid"}, nil
	}
	rep, err := s.Verify()
	if err != nil {
		return VerifyReport{}, err
	}
	if !rep.Valid {
		return rep, nil
	}
	if rep.Count < a.Seq {
		return VerifyReport{
			Valid:     false,
			Count:     rep.Count,
			HeadHash:  rep.HeadHash,
			BrokenSeq: rep.Count + 1,
			Reason:    fmt.Sprintf("ledger rollback detected: anchor expects seq >= %d, ledger only has %d", a.Seq, rep.Count),
		}, nil
	}
	if rep.Count == a.Seq && rep.HeadHash != a.HeadHash {
		return VerifyReport{
			Valid:     false,
			Count:     rep.Count,
			HeadHash:  rep.HeadHash,
			BrokenSeq: a.Seq,
			Reason:    fmt.Sprintf("ledger head hash diverges from anchor at seq %d", a.Seq),
		}, nil
	}
	if rep.Count > a.Seq {
		entries, rerr := s.Read()
		if rerr != nil {
			return VerifyReport{}, rerr
		}
		if a.Seq > 0 && entries[a.Seq-1].EntryHash != a.HeadHash {
			return VerifyReport{
				Valid:     false,
				Count:     rep.Count,
				HeadHash:  rep.HeadHash,
				BrokenSeq: a.Seq,
				Reason:    fmt.Sprintf("ledger history forked before anchor seq %d", a.Seq),
			}, nil
		}
	}
	return rep, nil
}

// readTailFromFile reads only the last non-empty JSONL line using a 4 KB stack buffer
// (growing only if the final entry exceeds 4 KB), validating syntax, RepoID, EntryHash,
// KeyID, and Ed25519 signature before chaining onto it.
func (s *Store) readTailFromFile(f *os.File) (int, string, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("stat ledger: %w", err)
	}
	if info.Size() == 0 {
		return 0, GenesisHash, nil
	}

	const maxLine = 4 * 1024 * 1024
	var stackBuf [4096]byte
	readSize := min(info.Size(), int64(len(stackBuf)))
	start := info.Size() - readSize
	n, err := f.ReadAt(stackBuf[:readSize], start)
	if err != nil && err != io.EOF {
		return 0, "", fmt.Errorf("read ledger tail: %w", err)
	}
	trimmed := bytes.TrimRight(stackBuf[:n], " \t\r\n")

	var tailLine []byte
	if len(trimmed) > 0 {
		if nl := bytes.LastIndexByte(trimmed, '\n'); nl >= 0 {
			tailLine = bytes.TrimSpace(trimmed[nl+1:])
		} else if start == 0 {
			tailLine = bytes.TrimSpace(trimmed)
		}
	}

	if tailLine == nil {
		// Rare fallback: trailing whitespace > 4 KB or final line > 4 KB.
		end := info.Size()
		for end > 0 {
			rs := min(end, int64(len(stackBuf)))
			st := end - rs
			rn, rerr := f.ReadAt(stackBuf[:rs], st)
			if rerr != nil && rerr != io.EOF {
				return 0, "", fmt.Errorf("read ledger tail whitespace: %w", rerr)
			}
			tr := bytes.TrimRight(stackBuf[:rn], " \t\r\n")
			if len(tr) > 0 {
				end = st + int64(len(tr))
				break
			}
			end = st
		}
		if end == 0 {
			return 0, "", fmt.Errorf("ledger contains only whitespace (corrupt)")
		}
		for chunkSize := int64(64 * 1024); ; chunkSize *= 2 {
			if chunkSize > maxLine {
				chunkSize = maxLine
			}
			rs := min(end, chunkSize)
			st := end - rs
			buf := make([]byte, rs)
			if _, rerr := f.ReadAt(buf, st); rerr != nil && rerr != io.EOF {
				return 0, "", fmt.Errorf("read ledger tail: %w", rerr)
			}
			if nl := bytes.LastIndexByte(buf, '\n'); nl >= 0 {
				tailLine = bytes.TrimSpace(buf[nl+1:])
				break
			}
			if st == 0 {
				tailLine = bytes.TrimSpace(buf)
				break
			}
			if chunkSize >= maxLine {
				return 0, "", fmt.Errorf("ledger tail line exceeds %d bytes", maxLine)
			}
		}
	}

	var last Entry
	if err := json.Unmarshal(tailLine, &last); err != nil {
		return 0, "", fmt.Errorf("corrupt ledger tail: %w", err)
	}
	if last.Seq < 1 {
		return 0, "", fmt.Errorf("invalid ledger tail seq %d", last.Seq)
	}
	if last.RepoID != s.repoID {
		return 0, "", fmt.Errorf("ledger tail repo_id mismatch: got %q want %q", last.RepoID, s.repoID)
	}
	if last.EntryHash != ComputeHash(last) {
		return 0, "", fmt.Errorf("ledger tail entry_hash mismatch at seq %d", last.Seq)
	}
	if s.keyring != nil {
		if last.KeyID != s.keyring.KeyID {
			return 0, "", fmt.Errorf("ledger tail key_id mismatch at seq %d: got %q want %q", last.Seq, last.KeyID, s.keyring.KeyID)
		}
		if !s.keyring.VerifyHex(last.EntryHash, last.Signature) {
			return 0, "", fmt.Errorf("ledger tail Ed25519 signature invalid at seq %d", last.Seq)
		}
	}
	return last.Seq, last.EntryHash, nil
}

func (s *Store) readAllUnlocked() ([]Entry, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []Entry{}, nil
		}
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	defer func() { _ = f.Close() }()

	entries := make([]Entry, 0)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("line %d invalid json: %w", lineNo, err)
		}
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger: %w", err)
	}
	return entries, nil
}

// Read returns all entries in chronological order.
func (s *Store) Read() ([]Entry, error) {
	var entries []Entry
	err := s.withLock(func() error {
		var rerr error
		entries, rerr = s.readAllUnlocked()
		return rerr
	})
	return entries, err
}

// HasEvent reports whether the ledger contains an entry matching eventType and target.
// Used as an independent local anchor (e.g. detecting deleted remotes.json).
func (s *Store) HasEvent(eventType, target string) (bool, error) {
	entries, err := s.Read()
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.EventType == eventType && (target == "" || e.Target == target) {
			return true, nil
		}
	}
	return false, nil
}

// Verify checks sequence continuity, RepoID binding, SHA-256 hash chaining,
// and strict Ed25519 key_id + signature validity.
func (s *Store) Verify() (VerifyReport, error) {
	var report VerifyReport
	err := s.withLock(func() error {
		f, err := os.Open(s.path)
		if err != nil {
			if os.IsNotExist(err) {
				if aerr := s.checkLocalAnchorUnlocked(0, GenesisHash); aerr != nil {
					report = VerifyReport{
						Valid:     false,
						Count:     0,
						HeadHash:  GenesisHash,
						BrokenSeq: 1,
						Reason:    aerr.Error(),
					}
					return nil
				}
				report = VerifyReport{Valid: true, Count: 0, HeadHash: GenesisHash}
				return nil
			}
			return fmt.Errorf("open ledger: %w", err)
		}
		defer func() { _ = f.Close() }()

		prevHash := GenesisHash
		expectedSeq := 1
		sawNonEmpty := false
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			sawNonEmpty = true
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				report = VerifyReport{
					Valid:     false,
					Count:     expectedSeq - 1,
					HeadHash:  prevHash,
					BrokenSeq: expectedSeq,
					Reason:    fmt.Sprintf("corrupt JSON at entry %d: %v", expectedSeq, err),
				}
				return nil
			}
			if bad := verifySingleEntry(e, expectedSeq, prevHash, s.repoID, s.keyring); bad != nil {
				report = *bad
				return nil
			}
			prevHash = e.EntryHash
			expectedSeq++
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("scan ledger: %w", err)
		}
		if !sawNonEmpty {
			if info, serr := f.Stat(); serr == nil && info.Size() > 0 {
				report = VerifyReport{
					Valid:     false,
					Count:     0,
					HeadHash:  GenesisHash,
					BrokenSeq: 1,
					Reason:    "ledger contains only whitespace (corrupt)",
				}
				return nil
			}
		}
		if aerr := s.checkLocalAnchorUnlocked(expectedSeq-1, prevHash); aerr != nil {
			report = VerifyReport{
				Valid:     false,
				Count:     expectedSeq - 1,
				HeadHash:  prevHash,
				BrokenSeq: expectedSeq,
				Reason:    aerr.Error(),
			}
			return nil
		}
		report = VerifyReport{
			Valid:    true,
			Count:    expectedSeq - 1,
			HeadHash: prevHash,
		}
		return nil
	})
	return report, err
}

func (s *Store) checkLocalAnchorUnlocked(count int, headHash string) error {
	raw, err := os.ReadFile(s.anchorPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read local head anchor: %w", err)
	}
	var a HeadAnchor
	if err := json.Unmarshal(raw, &a); err != nil {
		return fmt.Errorf("corrupt local head anchor: %w", err)
	}
	if a.RepoID != s.repoID {
		return fmt.Errorf("local head anchor repo_id mismatch: got %q want %q", a.RepoID, s.repoID)
	}
	if s.keyring != nil && (a.KeyID != s.keyring.KeyID || !s.keyring.VerifyHex(s.anchorMessage(a), a.Signature)) {
		return fmt.Errorf("local head anchor key_id or signature invalid (vault tampered)")
	}
	if count < a.Seq {
		return fmt.Errorf("ledger rollback or deletion detected: local anchor expects seq >= %d, ledger has %d", a.Seq, count)
	}
	if count == a.Seq && headHash != a.HeadHash {
		return fmt.Errorf("ledger head hash diverges from local anchor at seq %d", a.Seq)
	}
	return nil
}

func verifySingleEntry(e Entry, expectedSeq int, prevHash, wantRepoID string, kr *crypto.Keyring) *VerifyReport {
	if e.Seq != expectedSeq {
		return &VerifyReport{
			Valid:     false,
			Count:     expectedSeq - 1,
			HeadHash:  prevHash,
			BrokenSeq: expectedSeq,
			Reason:    fmt.Sprintf("sequence gap or reorder: expected %d, got %d", expectedSeq, e.Seq),
		}
	}
	if wantRepoID != "" && e.RepoID != wantRepoID {
		return &VerifyReport{
			Valid:     false,
			Count:     expectedSeq - 1,
			HeadHash:  prevHash,
			BrokenSeq: e.Seq,
			Reason:    fmt.Sprintf("repo_id mismatch at entry %d: got %q want %q", e.Seq, e.RepoID, wantRepoID),
		}
	}
	if e.PrevHash != prevHash {
		return &VerifyReport{
			Valid:     false,
			Count:     expectedSeq - 1,
			HeadHash:  prevHash,
			BrokenSeq: e.Seq,
			Reason:    fmt.Sprintf("prev_hash mismatch at entry %d", e.Seq),
		}
	}
	if e.EntryHash != ComputeHash(e) {
		return &VerifyReport{
			Valid:     false,
			Count:     expectedSeq - 1,
			HeadHash:  prevHash,
			BrokenSeq: e.Seq,
			Reason:    fmt.Sprintf("entry_hash mismatch at entry %d (content tampered)", e.Seq),
		}
	}
	if kr != nil {
		if e.KeyID != kr.KeyID {
			return &VerifyReport{
				Valid:     false,
				Count:     expectedSeq - 1,
				HeadHash:  prevHash,
				BrokenSeq: e.Seq,
				Reason:    fmt.Sprintf("untrusted key_id at entry %d: got %q want %q", e.Seq, e.KeyID, kr.KeyID),
			}
		}
		if !kr.VerifyHex(e.EntryHash, e.Signature) {
			return &VerifyReport{
				Valid:     false,
				Count:     expectedSeq - 1,
				HeadHash:  prevHash,
				BrokenSeq: e.Seq,
				Reason:    fmt.Sprintf("invalid Ed25519 signature at entry %d", e.Seq),
			}
		}
	}
	return nil
}

// VerifyEntries verifies an already-loaded slice of entries against kr (pass nil ONLY for explicit hash-only inspection).
func VerifyEntries(entries []Entry, kr *crypto.Keyring) VerifyReport {
	prevHash := GenesisHash
	for i, e := range entries {
		if bad := verifySingleEntry(e, i+1, prevHash, "", kr); bad != nil {
			return *bad
		}
		prevHash = e.EntryHash
	}
	return VerifyReport{Valid: true, Count: len(entries), HeadHash: prevHash}
}
