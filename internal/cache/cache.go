// Package cache keeps cluster tokens on disk between kubectl invocations, one file per key,
// readable by the user only.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const claimSuffix = ".claim"

// Entry is a cached token.
type Entry struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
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
	c.pruneClaims()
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

// Claim records that e's token was handed to the process caller. It reports false when that
// process had the token already.
func (c *Cache) Claim(e Entry, caller int) (bool, error) {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return false, err
	}
	name := fmt.Sprintf("%s.%d.%d%s", Key(e.Token), e.ExpiresAt.Unix(), caller, claimSuffix)
	f, err := os.OpenFile(filepath.Join(c.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

// pruneClaims removes the claims of expired tokens.
func (c *Cache) pruneClaims() {
	claims, _ := filepath.Glob(filepath.Join(c.dir, "*"+claimSuffix))
	for _, path := range claims {
		parts := strings.Split(filepath.Base(path), ".")
		if len(parts) != 4 {
			continue
		}
		expires, err := strconv.ParseInt(parts[1], 10, 64)
		if err == nil && time.Unix(expires, 0).Before(c.now()) {
			_ = os.Remove(path)
		}
	}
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
