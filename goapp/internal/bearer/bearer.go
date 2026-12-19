// bearer 包把用户输入的 API token 规范化为 Authorization
// 请求头的值。用户经常从文档里粘贴完整的 "Bearer <token>" 字符串；
// 接受这种输入可以避免发出去时出现重复的 scheme。
package bearer

import "strings"

// Header 为 raw 返回 "Bearer <token>"。会去掉首尾空白以及
// 开头重复出现的 "Bearer " scheme（不区分大小写）。
func Header(raw string) string {
	token := strings.TrimSpace(raw)
	for len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	return "Bearer " + token
}
