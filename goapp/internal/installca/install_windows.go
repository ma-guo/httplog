package installca

import (
	"crypto/sha1"
	"fmt"
	"syscall"
	"unsafe"
)

// Windows CryptoAPI entry points. Installing through CryptoAPI needs no
// elevation and no PowerShell: the root goes into the current user's Root
// store, which is what Chromium/CEF and WinHTTP read. The previous build shelled
// out to certutil and then to an elevated PowerShell, and a declined UAC prompt
// left the certificate untrusted while the UI still reported success.
var (
	crypt32                              = syscall.NewLazyDLL("crypt32.dll")
	procCertOpenStore                    = crypt32.NewProc("CertOpenStore")
	procCertAddEncodedCertificateToStore = crypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertFindCertificateInStore       = crypt32.NewProc("CertFindCertificateInStore")
	procCertFreeCertificateContext       = crypt32.NewProc("CertFreeCertificateContext")
	procCertCloseStore                   = crypt32.NewProc("CertCloseStore")
)

const (
	certStoreProvSystem         = 10
	certSystemStoreCurrentUser  = 0x00010000
	certSystemStoreLocalMachine = 0x00020000
	certStoreAddReplaceExisting = 3
	x509AsnEncoding             = 0x00000001
	pkcs7AsnEncoding            = 0x00010000
	certEncodingAll             = x509AsnEncoding | pkcs7AsnEncoding

	// CERT_FIND_SHA1_HASH is (CERT_COMPARE_SHA1_HASH << CERT_COMPARE_SHIFT),
	// i.e. 1 << 16. It used to be written as 0x00040000, which is actually
	// CERT_FIND_MD5_HASH: the lookup then compared a 20-byte SHA-1 blob as an
	// MD5 hash, so a correctly installed CA was never found. That made the UI
	// show "未信任" and made the install report a bogus read-back failure.
	certFindSHA1Hash = 1 << 16
)

type cryptHashBlob struct {
	cbData uint32
	pbData *byte
}

func platformInstall(caPath string) Result {
	der, _, err := readCertDER(caPath)
	if err != nil {
		return Result{OK: false, Message: err.Error()}
	}
	store, err := openRootStore(certSystemStoreCurrentUser)
	if err != nil {
		return Result{OK: false, Message: "打开 Windows 证书库失败：" + err.Error()}
	}
	var added uintptr
	ok, _, callErr := procCertAddEncodedCertificateToStore.Call(
		store,
		certEncodingAll,
		uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)),
		certStoreAddReplaceExisting,
		uintptr(unsafe.Pointer(&added)),
	)
	// Read the store back before closing: a "success" that does not appear in
	// the store is the failure mode that made the old flow silently useless.
	found := added != 0 || certInStore(store, der)
	if added != 0 {
		procCertFreeCertificateContext.Call(added)
	}
	procCertCloseStore.Call(store, 0)
	if ok == 0 {
		return Result{OK: false, Message: "写入 Windows 证书库失败：" + errnoText(callErr) +
			"\n可手动双击导入：" + manualCertPath(caPath)}
	}
	if !found {
		return Result{OK: false, Message: "证书库返回成功，但回读不到该证书。请手动双击导入：" +
			manualCertPath(caPath)}
	}
	// Re-open a fresh handle: this is the same lookup the UI status uses.
	if trusted, _ := trustStatus(caPath); !trusted {
		return Result{OK: false, Message: "证书已写入，但重新打开证书库仍查不到。请手动双击导入：" +
			manualCertPath(caPath)}
	}
	sum := sha1.Sum(der)
	return Result{OK: true, Message: "CA 已加入当前用户的受信任根证书库（SHA-1 " +
		fmt.Sprintf("%X", sum) + "）。请完全退出目标程序后重新启动。"}
}

// trustStatus looks the certificate up by SHA-1 thumbprint. Both the current
// user's store and the local machine store are checked, because older builds
// imported the CA machine-wide through an elevated certutil call; reporting
// "not trusted" for that certificate was a false alarm. It queries the stores
// directly instead of going through x509.SystemCertPool, whose result is cached
// for the process lifetime and would still report the pre-install state.
func trustStatus(caPath string) (bool, bool) {
	der, _, err := readCertDER(caPath)
	if err != nil {
		return false, false
	}
	opened := 0
	for _, flags := range []uintptr{certSystemStoreCurrentUser, certSystemStoreLocalMachine} {
		store, err := openRootStore(flags)
		if err != nil {
			continue
		}
		opened++
		found := certInStore(store, der)
		procCertCloseStore.Call(store, 0)
		if found {
			return true, true
		}
	}
	if opened == 0 {
		// Neither store could be opened. Reporting "not trusted" would send the
		// user chasing a certificate problem that was really an access error.
		return false, false
	}
	return false, true
}

func certInStore(store uintptr, der []byte) bool {
	sum := sha1.Sum(der)
	blob := cryptHashBlob{cbData: uint32(len(sum)), pbData: &sum[0]}
	ctx, _, _ := procCertFindCertificateInStore.Call(
		store,
		certEncodingAll,
		0,
		certFindSHA1Hash,
		uintptr(unsafe.Pointer(&blob)),
		0,
	)
	if ctx == 0 {
		return false
	}
	procCertFreeCertificateContext.Call(ctx)
	return true
}

func openRootStore(flags uintptr) (uintptr, error) {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	h, _, callErr := procCertOpenStore.Call(
		certStoreProvSystem,
		0,
		0,
		flags,
		uintptr(unsafe.Pointer(name)),
	)
	if h == 0 {
		return 0, fmt.Errorf("%s", errnoText(callErr))
	}
	return h, nil
}

// Crypt32 usually reports failure only through its return value, so errno is
// often 0; avoid printing "The operation completed successfully" as an error.
func errnoText(err error) string {
	if err == nil {
		return "未知错误"
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 0 {
		return "未知错误"
	}
	return err.Error()
}
