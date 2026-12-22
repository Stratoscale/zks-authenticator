// Package cache keeps cluster tokens on disk between kubectl invocations, one file per key,
// readable by the user only.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Entry is a cached token.
type Entry struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	// ServedTo are the processes the token was handed to.
	ServedTo []int `json:"served_to,omitempty"`
}

// Cache is a directory of entries.
type Cache struct {
	dir string
	now func() time.Time
}

// New returns the cache in dir.
func New(dir string) *Cache {
	return &Cache{dir: dir, now: time.Now}
}

// DefaultDir is zks-authenticator's directory under the user's cache directory.
func DefaultDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "zks-authenticator"), nil
}

// Key names an entry by the parts that decide which token it is.
func Key(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// Get returns the entry under key when it is still valid for at least minValidity.
func (c *Cache) Get(key string, minValidity time.Duration) (*Entry, bool) {
	raw, err := os.ReadFile(c.path(key))
	if err != nil {
		return nil, false
	}
	var e Entry
	if json.Unmarshal(raw, &e) != nil || e.Token == "" {
		return nil, false
	}
	if !e.ExpiresAt.After(c.now().Add(minValidity)) {
		return nil, false
	}
	return &e, true
}

// Put stores e under key, replacing the previous entry atomically.
func (c *Cache) Put(key string, e Entry) error {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.dir, key+".*.tmp")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), c.path(key))
}

// Delete removes the entry under key, if any.
func (c *Cache) Delete(key string) error {
	err := os.Remove(c.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Clear removes every entry.
func (c *Cache) Clear() error {
	return os.RemoveAll(c.dir)
}

func (c *Cache) path(key string) string {
	return filepath.Join(c.dir, key+".json")
}
