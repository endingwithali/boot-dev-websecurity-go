package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength   = 128
	memoryKiB   = 19 * 1024
	iterations  = 2
	parallelism = 1
	keyLen      = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	// generate a 16 byte salt with crypto/rand
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	//derive 32 byte argon2id key using 10 mib memory 2 itterationand 1 lane
	derivedKey := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, keyLen)
	encoded := encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   memoryKiB,
		iterations:  iterations,
		parallelism: parallelism,
		salt:        salt,
		derivedKey:  derivedKey,
	})
	return encoded, nil
}

func Verify(password, encodedHash string) bool {
	if legacyVerify(password, encodedHash) {
		return true
	}
	parsedHash, ok := parseArgon2idHash(encodedHash)
	if !ok || parsedHash.version != argon2.Version {
		return false
	}
	derivedKey := argon2.IDKey([]byte(password), parsedHash.salt, parsedHash.iterations, parsedHash.memoryKiB, parsedHash.parallelism, keyLen)
	return subtle.ConstantTimeCompare(derivedKey, parsedHash.derivedKey) == 1
}

func legacyVerify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if !ok {
		return false
	}
	candidateHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
}

func NeedsRehash(encodedHash string) bool {
	if _, ok := decodeLegacyHash(encodedHash); ok {
		return true
	}

	hashed, ok := parseArgon2idHash(encodedHash)
	if !ok {
		return false
	}
	if hashed.version != argon2.Version || hashed.memoryKiB != memoryKiB || hashed.parallelism != parallelism || hashed.iterations != iterations || len(hashed.derivedKey) != keyLen {
		return true
	}
	return false
}
