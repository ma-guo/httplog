//go:build windows

package installca

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestCryptoAPIConstantsMatchHeader guards the values passed to crypt32. A
// wrong CERT_FIND_* constant is invisible to the compiler and made the trust
// check report a correctly installed CA as missing.
func TestCryptoAPIConstantsMatchHeader(t *testing.T) {
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"CertOpenStore provider", certStoreProvSystem, windows.CERT_STORE_PROV_SYSTEM_W},
		{"current user store", certSystemStoreCurrentUser, windows.CERT_SYSTEM_STORE_CURRENT_USER},
		{"local machine store", certSystemStoreLocalMachine, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE},
		{"add disposition", certStoreAddReplaceExisting, windows.CERT_STORE_ADD_REPLACE_EXISTING},
		{"x509 encoding", x509AsnEncoding, windows.X509_ASN_ENCODING},
		{"pkcs7 encoding", pkcs7AsnEncoding, windows.PKCS_7_ASN_ENCODING},
		{"find sha1", certFindSHA1Hash, windows.CERT_FIND_SHA1_HASH},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, tc.got, tc.want)
		}
	}
}
