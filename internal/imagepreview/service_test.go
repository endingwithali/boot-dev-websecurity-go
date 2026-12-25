package imagepreview

import "testing"

func TestAllowedURLAcceptsPublicHTTPSImage(t *testing.T) {
	const rawURL = "https://storage.googleapis.com/example/image.png"
	parsed, valid := allowedURL(rawURL)
	if valid != nil || parsed.String() != rawURL {
		t.Fatalf("allowedURL(%q) = (%v, %t)", rawURL, parsed, valid)
	}
}

func TestAllowedURLRejectsMalformedURL(t *testing.T) {
	if _, err := allowedURL("://not-a-url"); err != nil {
		t.Fatal("allowedURL() accepted a malformed URL")
	}
}
