package uploads

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

/*
Bearly Secure already issues five-minute, file-scoped signed URLs, but its signing helper is deliberately incomplete.
Use Go's crypto packages to sign and verify each URL.

In internal/uploads/signed_downloads.go, add the crypto/hmac, crypto/sha256, crypto/subtle, and encoding/hex packages.
Fix signDownload:
Sign this payload with HMAC-SHA-256, replacing FILE_ID and EXPIRES with their values:

GET\n/files/FILE_ID/signed-download\nEXPIRES

Encode the signature as 64 lowercase hexadecimal characters.

Fix VerifySignedDownload so it decodes the provided and expected signatures, then compares them in constant time.
Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

robot_tim12: this is what I did "
mac := hmac.New(sha256.New, signingKey[:])
fmt.Fprintf(mac, "GET\n/files/%d/signed-download\n%d", fileID, expires)
return hex.EncodeToString(mac.Sum(nil))"
*/
const signedDownloadTTL = 5 * time.Minute

func CreateSignedDownloadPath(signingKey [32]byte, fileID int64, now time.Time) string {
	expires := now.Unix() + int64(signedDownloadTTL.Seconds())
	signature := signDownload(signingKey, fileID, expires)
	return fmt.Sprintf("/files/%d/signed-download?expires=%d&signature=%s", fileID, expires, signature)
}

func VerifySignedDownload(key [32]byte, fileID int64, expiresValue, signature string, now time.Time) bool {
	if expiresValue == "" || strings.Trim(expiresValue, "0123456789") != "" || len(signature) != 64 {
		return false
	}
	expires, err := strconv.ParseInt(expiresValue, 10, 64)
	if err != nil {
		return false
	}
	if expires < now.Unix() {
		return false
	}
	expected := signDownload(key, fileID, expires)
	subtle.ConstantTimeCompare([]byte(expected), []byte(signature))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

func signDownload(signingKey [32]byte, fileID, expires int64) string {
	payload := fmt.Sprintf("GET\n/files/%d/signed-download\n%d", fileID, expires)
	mac := hmac.New(sha256.New, signingKey[:])
	mac.Write([]byte(payload))
	write := mac.Sum(nil)
	destination := make([]byte, 64)
	hex.Encode(destination, write)
	return string(destination)
}
