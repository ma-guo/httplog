package installca

import (
	"crypto/sha1"
	"fmt"
	"syscall"
	"unsafe"
)

// Windows CryptoAPI 入口。通过 CryptoAPI 安装不需要提权，
// 也不需要 PowerShell：根证书会放进当前用户的 Root
// 存储区，Chromium/CEF 和 WinHTTP 读取的就是这里。旧版本会调用
// certutil，再调用提权的 PowerShell；一旦 UAC 提示被拒绝，
// 证书仍未受信任，界面却仍报告成功。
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

	// CERT_FIND_SHA1_HASH 等于 (CERT_COMPARE_SHA1_HASH << CERT_COMPARE_SHIFT)，
	// 即 1 << 16。以前写成 0x00040000，那其实是
	// CERT_FIND_MD5_HASH：查找时把 20 字节的 SHA-1 数据当作
	// MD5 哈希来比较，因此正确安装的 CA 永远查不到。这会让界面
	// 显示“未信任”，安装也误报回读失败。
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
	// 关闭句柄前回读存储区：如果显示“成功”但存储区里
	// 找不到，就是旧流程静默失效的失败模式。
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
	// 重新打开一个新句柄：界面状态查询用的就是这次查找。
	if trusted, _ := trustStatus(caPath); !trusted {
		return Result{OK: false, Message: "证书已写入，但重新打开证书库仍查不到。请手动双击导入：" +
			manualCertPath(caPath)}
	}
	sum := sha1.Sum(der)
	return Result{OK: true, Message: "CA 已加入当前用户的受信任根证书库（SHA-1 " +
		fmt.Sprintf("%X", sum) + "）。请完全退出目标程序后重新启动。"}
}

// trustStatus 按 SHA-1 指纹查找证书。当前用户存储区和
// 本地计算机存储区都会检查，因为旧版本曾通过提权的
// certutil 调用把 CA 导入到整台机器；对那张证书
// 报告“未受信任”是误报。它直接查询存储区，
// 而不经过 x509.SystemCertPool，因为后者的结果会在
// 进程生命周期内缓存，仍会报告安装前的状态。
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
		// 两个存储区都打不开。报告“未受信任”会让
		// 用户去排查其实是访问权限错误的证书问题。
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

// Crypt32 通常只通过返回值报告失败，errno 往往是
// 0；避免把 "The operation completed successfully" 当成错误打印出来。
func errnoText(err error) string {
	if err == nil {
		return "未知错误"
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 0 {
		return "未知错误"
	}
	return err.Error()
}
