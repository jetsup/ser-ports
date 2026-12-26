package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	PermView     = "ports.view"
	PermScan     = "ports.scan"
	PermSettings = "settings.manage"
	PermUsers    = "users.manage"
)

type Permission struct{ ID, Label string }

var allPermissions = []Permission{
	{PermView, "View ports"},
	{PermScan, "Run a scan now"},
	{PermSettings, "Change settings"},
	{PermUsers, "Manage users and groups"},
}

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

type User struct {
	ID          int64
	Username    string
	IsSuper     bool
	Disabled    bool
	MustChange  bool
	TOTPEnabled bool
	Own         []string // granted to the user directly
	Effective   []string // Own plus everything from groups
	GroupIDs    []int64
}

func (u *User) Can(perm string) bool {
	return u != nil && (u.IsSuper || slices.Contains(u.Effective, perm))
}

// holdsAll reports whether u has every permission in perms, so that a
// delegated manager can never hand out (or take over) more than they have.
func (u *User) holdsAll(perms []string) bool {
	for _, p := range perms {
		if !u.Can(p) {
			return false
		}
	}
	return true
}

func (u *User) canManage(target *User) bool {
	if !u.Can(PermUsers) {
		return false
	}
	if u.IsSuper {
		return true
	}
	return !target.IsSuper && u.holdsAll(target.Effective)
}

func checkPassword(p string) error {
	if len(p) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	if len(p) > 72 {
		return errors.New("password must be at most 72 bytes")
	}
	return nil
}

func hashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), 11)
	return string(h), err
}

// hashing limits concurrent bcrypt work, so a flood of sign-in attempts cannot
// take the CPU away from the server's other services.
var hashing = make(chan struct{}, 2)

func passwordMatches(hash, password string) bool {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// dummyHash keeps login timing the same for unknown usernames.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), 11)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails (crypto/rand crashes the program instead)
	return b
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func seal(key [32]byte, plain []byte) []byte {
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := randomBytes(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plain, nil)
}

func unseal(key [32]byte, box []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	if len(box) < gcm.NonceSize() {
		return nil, errors.New("corrupt secret")
	}
	return gcm.Open(nil, box[:gcm.NonceSize()], box[gcm.NonceSize():], nil)
}

// TOTP per RFC 6238 (SHA-1, 6 digits, 30 s), as used by authenticator apps.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// verifyTOTP accepts one step of clock drift and returns the matched step so
// the caller can refuse to accept the same code twice.
func verifyTOTP(secret []byte, code string, lastStep int64, now time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	cur := now.Unix() / 30
	for _, step := range []int64{cur - 1, cur, cur + 1} {
		if step > lastStep && subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func newRecoveryCodes() []string {
	codes := make([]string, 8)
	for i := range codes {
		s := strings.ToLower(b32.EncodeToString(randomBytes(7)))[:10]
		codes[i] = s[:5] + "-" + s[5:]
	}
	return codes
}

func recoveryHash(code string) []byte {
	code = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	return tokenHash(code)
}

// limiter slows down password and code guessing.
type limiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

const (
	limitWindow = 15 * time.Minute
	limitMax    = 8
)

func newLimiter() *limiter { return &limiter{fails: map[string][]time.Time{}} }

// attempt records a try and reports whether it is allowed.
func (l *limiter) attempt(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-limitWindow)
	if len(l.fails) > 10000 {
		for k, v := range l.fails {
			if v[len(v)-1].Before(cut) {
				delete(l.fails, k)
			}
		}
	}
	recent := slices.DeleteFunc(l.fails[key], func(t time.Time) bool { return t.Before(cut) })
	if len(recent) >= limitMax {
		l.fails[key] = recent
		return false
	}
	l.fails[key] = append(recent, time.Now())
	return true
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
