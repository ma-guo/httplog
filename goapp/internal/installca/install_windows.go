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
	certStoreAddReplaceExisting = 3
	certFindSHA1Hash            = 0x00040000
	x509AsnEncoding             = 0x00000001
	pkcs7AsnEncoding            = 0x00010000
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
	store, err := openUserRootStore()
	if err != nil {
		return Result{OK: false, Message: "打开 Windows 证书库失败：" + err.Error()}
	}
	defer procCertCloseStore.Call(store, 0)

	ok, _, addErr := procCertAddEncodedCertificateToStore.Call(
		store,
		x509AsnEncoding|pkcs7AsnEncoding,
		uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)),
		certStoreAddReplaceExisting,
		0,
	)
	if ok == 0 {
		return Result{OK: false, Message: "写入 Windows 证书库失败：" + addErr.Error() +
			"\n可手动双击证书导入：" + caPath}
	}
	return Result{OK: true, Message: "CA 已加入当前用户的受信任根证书库。请完全退出目标程序后重新启动。"}
}

// trustStatus looks the certificate up by SHA-1 thumbprint in the current
// user's Root store. It queries the store directly instead of going through
// x509.SystemCertPool, whose result is cached for the process lifetime and
// would still report the pre-install state.
func trustStatus(caPath string) (bool, bool) {
	der, _, err := readCertDER(caPath)
	if err != nil {
		return false, false
	}
	store, err := openUserRootStore()
	if err != nil {
		return false, false
	}
	defer procCertCloseStore.Call(store, 0)

	sum := sha1.Sum(der)
	blob := cryptHashBlob{cbData: uint32(len(sum)), pbData: &sum[0]}
	ctx, _, _ := procCertFindCertificateInStore.Call(
		store,
		x509AsnEncoding|pkcs7AsnEncoding,
		0,
		certFindSHA1Hash,
		uintptr(unsafe.Pointer(&blob)),
		0,
	)
	if ctx == 0 {
		return false, true
	}
	procCertFreeCertificateContext.Call(ctx)
	return true, true
}

func openUserRootStore() (uintptr, error) {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	h, _, callErr := procCertOpenStore.Call(
		certStoreProvSystem,
		0,
		0,
		certSystemStoreCurrentUser,
		uintptr(unsafe.Pointer(name)),
	)
	if h == 0 {
		return 0, fmt.Errorf("%v", callErr)
	}
	return h, nil
}
