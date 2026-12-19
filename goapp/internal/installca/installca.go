// installca 包信任生成的 MITM 根证书，让目标应用
// 接受被拦截的 TLS 连接。每个平台都会安装到该平台的
// 用户信任存储区，然后回读确认证书确实存在，
// 因为这里一旦静默失败，看起来就像目标应用故障
// （“网络错误”、空白页），而不像代理错误。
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

// Result 报告安装结果。
type Result struct {
	OK      bool
	Message string
}

// Install 把 caPath 作为根证书信任给当前用户（必要时
// 也给整台机器）。
func Install(caPath string) Result {
	if caPath == "" {
		return Result{OK: false, Message: "CA 证书尚未生成，请先启动代理。"}
	}
	if _, err := os.Stat(caPath); err != nil {
		return Result{OK: false, Message: "找不到 CA 文件：" + caPath}
	}
	// Windows 的证书向导不接受 .pem。确保存在一个
	// .cer 扩展名的 DER 副本，即使代理尚未发布它
	// （例如升级后沿用已有 CA 目录时）。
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

// manualCertPath 返回自动安装失败时用户应双击的文件。
// Windows 无法用证书向导打开 .pem，因此在
// Windows 上优先使用已发布的 DER 副本。
func manualCertPath(caPath string) string {
	cand := strings.TrimSuffix(caPath, filepath.Ext(caPath)) + ".cer"
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	return caPath
}

// Trusted 报告 caPath 当前是否被操作系统用户存储区信任。
// 未实现检查的平台 known 为 false，让调用方
// 可以避免显示误导性的“未信任”标记。
func Trusted(caPath string) (trusted, known bool) {
	if caPath == "" {
		return false, false
	}
	return trustStatus(caPath)
}

// Fingerprint 返回 caPath 处 CA 的大写 SHA-1 指纹。
func Fingerprint(caPath string) string {
	der, _, err := readCertDER(caPath)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// readCertDER 解析 path 处的 PEM（或原始 DER）根证书。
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
