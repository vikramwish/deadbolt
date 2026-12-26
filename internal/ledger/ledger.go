package ledger

import (
	"bufio"
	"bytes"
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
	path     string
	lockPath string
	repoID   string
	keyring  *crypto.Keyring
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
		path:     filepath.Join(dir, "ledger.jsonl"),
		lockPath: filepath.Join(dir, "ledger.lock"),
		repoID:   repoID,
		keyring:  kr,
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
	return crypto.SHA256Hex([]byte(e.PrevHash + "\n" + string(raw)))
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
// by reading and validating only the tail record from EOF under the exclusive lock.
func (s *Store) Append(in Input) (Entry, error) {
	var out Entry
	err := s.withLock(func() error {
		prevSeq, prevHash, err := s.readTailFastUnlocked()
		if err != nil {
			return err
		}
		entry := Entry{
			Seq:       prevSeq + 1,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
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

		line, err := json.Marshal(entry)
		if err != nil {
			return fmt.Errorf("marshal entry: %w", err)
		}
		line = append(line, '\n')

		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open ledger: %w", err)
		}
		if _, err := f.Write(line); err != nil {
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
		out = entry
		return nil
	})
	return out, err
}

// readTailFastUnlocked reads only the last non-empty JSONL line by seeking backwards from EOF,
// validating JSON syntax, RepoID, EntryHash, KeyID, and Ed25519 signature before chaining onto it.
func (s *Store) readTailFastUnlocked() (int, string, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, GenesisHash, nil
		}
		return 0, "", fmt.Errorf("open ledger: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("stat ledger: %w", err)
	}
	if info.Size() == 0 {
		return 0, GenesisHash, nil
	}

	const initialChunk = 64 * 1024
	const maxLine = 4 * 1024 * 1024
	end := info.Size()
	chunkSize := int64(initialChunk)

	// Skip trailing whitespace/newlines at EOF first.
	for end > 0 {
		readSize := min(end, int64(256))
		start := end - readSize
		buf := make([]byte, readSize)
		if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
			return 0, "", fmt.Errorf("read ledger tail whitespace: %w", err)
		}
		trimmed := bytes.TrimRight(buf, " \t\r\n")
		if len(trimmed) > 0 {
			end = start + int64(len(trimmed))
			break
		}
		end = start
	}
	if end == 0 {
		return 0, "", fmt.Errorf("ledger contains only whitespace (corrupt)")
	}

	var tailLine []byte
	for {
		if chunkSize > maxLine {
			chunkSize = maxLine
		}
		readSize := min(end, chunkSize)
		start := end - readSize
		buf := make([]byte, readSize)
		if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
			return 0, "", fmt.Errorf("read ledger tail: %w", err)
		}
		nl := bytes.LastIndexByte(buf, '\n')
		if nl >= 0 {
			tailLine = bytes.TrimSpace(buf[nl+1:])
			break
		}
		if start == 0 {
			tailLine = bytes.TrimSpace(buf)
			break
		}
		if chunkSize >= maxLine {
			return 0, "", fmt.Errorf("ledger tail line exceeds %d bytes", maxLine)
		}
		chunkSize *= 2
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
		report = VerifyReport{
			Valid:    true,
			Count:    expectedSeq - 1,
			HeadHash: prevHash,
		}
		return nil
	})
	return report, err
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
