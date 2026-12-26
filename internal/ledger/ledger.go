package ledger

import (
	"bufio"
	"encoding/json"
	"fmt"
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

// Append chains, signs, and durably appends a new entry to ledger.jsonl.
func (s *Store) Append(in Input) (Entry, error) {
	var out Entry
	err := s.withLock(func() error {
		prevSeq, prevHash, err := s.readTailUnlocked()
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

func (s *Store) readTailUnlocked() (int, string, error) {
	entries, err := s.readAllUnlocked()
	if err != nil {
		return 0, "", err
	}
	if len(entries) == 0 {
		return 0, GenesisHash, nil
	}
	last := entries[len(entries)-1]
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

// Verify checks sequence continuity, SHA-256 hash chaining, and Ed25519 signatures.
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
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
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
			if e.Seq != expectedSeq {
				report = VerifyReport{
					Valid:     false,
					Count:     expectedSeq - 1,
					HeadHash:  prevHash,
					BrokenSeq: expectedSeq,
					Reason:    fmt.Sprintf("sequence gap or reorder: expected %d, got %d", expectedSeq, e.Seq),
				}
				return nil
			}
			if e.PrevHash != prevHash {
				report = VerifyReport{
					Valid:     false,
					Count:     expectedSeq - 1,
					HeadHash:  prevHash,
					BrokenSeq: e.Seq,
					Reason:    fmt.Sprintf("prev_hash mismatch at entry %d", e.Seq),
				}
				return nil
			}
			wantHash := ComputeHash(e)
			if e.EntryHash != wantHash {
				report = VerifyReport{
					Valid:     false,
					Count:     expectedSeq - 1,
					HeadHash:  prevHash,
					BrokenSeq: e.Seq,
					Reason:    fmt.Sprintf("entry_hash mismatch at entry %d (content tampered)", e.Seq),
				}
				return nil
			}
			if s.keyring != nil && e.KeyID == s.keyring.KeyID && !s.keyring.VerifyHex(e.EntryHash, e.Signature) {
				report = VerifyReport{
					Valid:     false,
					Count:     expectedSeq - 1,
					HeadHash:  prevHash,
					BrokenSeq: e.Seq,
					Reason:    fmt.Sprintf("invalid Ed25519 signature at entry %d", e.Seq),
				}
				return nil
			}
			prevHash = e.EntryHash
			expectedSeq++
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("scan ledger: %w", err)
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

// VerifyEntries verifies an already-loaded slice of entries against kr (may be nil for hash-only check).
func VerifyEntries(entries []Entry, kr *crypto.Keyring) VerifyReport {
	prevHash := GenesisHash
	for i, e := range entries {
		expectedSeq := i + 1
		if e.Seq != expectedSeq {
			return VerifyReport{
				Valid:     false,
				Count:     i,
				HeadHash:  prevHash,
				BrokenSeq: expectedSeq,
				Reason:    fmt.Sprintf("sequence gap or reorder: expected %d, got %d", expectedSeq, e.Seq),
			}
		}
		if e.PrevHash != prevHash {
			return VerifyReport{
				Valid:     false,
				Count:     i,
				HeadHash:  prevHash,
				BrokenSeq: e.Seq,
				Reason:    fmt.Sprintf("prev_hash mismatch at entry %d", e.Seq),
			}
		}
		if e.EntryHash != ComputeHash(e) {
			return VerifyReport{
				Valid:     false,
				Count:     i,
				HeadHash:  prevHash,
				BrokenSeq: e.Seq,
				Reason:    fmt.Sprintf("entry_hash mismatch at entry %d (content tampered)", e.Seq),
			}
		}
		if kr != nil && e.KeyID == kr.KeyID && !kr.VerifyHex(e.EntryHash, e.Signature) {
			return VerifyReport{
				Valid:     false,
				Count:     i,
				HeadHash:  prevHash,
				BrokenSeq: e.Seq,
				Reason:    fmt.Sprintf("invalid Ed25519 signature at entry %d", e.Seq),
			}
		}
		prevHash = e.EntryHash
	}
	return VerifyReport{Valid: true, Count: len(entries), HeadHash: prevHash}
}
