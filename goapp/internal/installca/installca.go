// Package installca trusts the generated MITM root certificate so the target
// application accepts the intercepted TLS connections. Each platform installs
// into that platform's user trust store and then re-reads the store to confirm
// the certificate is really there, because a silent failure here looks like a
// broken target app ("网络错误", blank pages) rather than a proxy error.
package installca

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// Result reports what happened.
type Result struct {
	OK      bool
	Message string
}

// Install trusts caPath as a root certificate for the current user (and, where
// needed, for the machine).
func Install(caPath string) Result {
	if caPath == "" {
		return Result{OK: false, Message: "CA 证书尚未生成，请先启动代理。"}
	}
	if _, err := os.Stat(caPath); err != nil {
		return Result{OK: false, Message: "找不到 CA 文件：" + caPath}
	}
	// Windows' certificate wizard does not accept .pem. Make sure a DER copy
	// with the .cer extension exists even when the proxy has not published it
	// yet (for example after upgrading with an existing CA directory).
	if der, _, err := readCertDER(caPath); err == nil {
		cer := strings.TrimSuffix(caPath, filepath.Ext(caPath)) + ".cer"
		if _, statErr := os.Stat(cer); os.IsNotExist(statErr) {
			_ = os.WriteFile(cer, der, 0o644)
		}
	}
	res := platformInstall(caPath)
	if !res.OK {
		log.Printf("CA 安装失败: %s", res.Message)
		return res
	}
	if trusted, known := Trusted(caPath); known && !trusted {
		res = Result{OK: false, Message: res.Message + "，但在证书库里没有查到该证书。请手动双击导入：" + manualCertPath(caPath)}
		log.Printf("CA 安装后回读失败: %s", res.Message)
		return res
	}
	log.Printf("CA 安装成功: %s", res.Message)
	return res
}

// manualCertPath returns the file a user should double-click when automatic
// installation fails. Windows cannot open .pem in the certificate wizard, so
// the published DER copy is preferred there.
func manualCertPath(caPath string) string {
	cand := strings.TrimSuffix(caPath, filepath.Ext(caPath)) + ".cer"
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	return caPath
}

// Trusted reports whether caPath is currently trusted by the OS user store.
// known is false on platforms where the check is not implemented, so callers
// can avoid showing a misleading "未信任" badge.
func Trusted(caPath string) (trusted, known bool) {
	if caPath == "" {
		return false, false
	}
	return trustStatus(caPath)
}

// Fingerprint returns the uppercase SHA-1 thumbprint of the CA at caPath.
func Fingerprint(caPath string) string {
	der, _, err := readCertDER(caPath)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// readCertDER parses the PEM (or raw DER) root certificate at path.
func readCertDER(path string) ([]byte, *x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	der := data
	if blk, _ := pem.Decode(data); blk != nil {
		der = blk.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("解析 CA 证书失败: %w", err)
	}
	return der, cert, nil
}
