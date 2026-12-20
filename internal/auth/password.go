// Package auth holds password hashing and bearer-token helpers.
package auth

import (
	"errors"

	"golang.org/x/crypto/bcrypt"
)

const (
	// bcryptCost 12 is roughly 250 ms per hash on current hardware: slow
	// enough to hurt brute-forcing, fast enough for a login form.
	bcryptCost = 12

	MinPasswordLen = 8
	// MaxPasswordLen is 64 because bcrypt silently truncates input beyond 72
	// bytes. Capping below that guarantees nothing is silently cut off.
	// Do not raise this above 72.
	MaxPasswordLen = 64
)

// ErrPasswordLength is returned when a password is outside 8-64 characters.
var ErrPasswordLength = errors.New("password must be between 8 and 64 characters")

// HashPassword hashes pw with bcrypt.
//
// Tradeoff: argon2id is OWASP's first pick for new systems; bcrypt is used here
// because it has a smaller misuse surface (no memory/parallelism parameters to
// get wrong) and is ubiquitous.
func HashPassword(pw string) (string, error) {
	if n := len(pw); n < MinPasswordLen || n > MaxPasswordLen {
		return "", ErrPasswordLength
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword reports whether pw matches hash. The comparison is constant-time.
func CheckPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}
