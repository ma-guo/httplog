package model

import "strings"

// HeaderMap 以界面和 HAR 导出期望的形式保存 HTTP 头：
// 每个头名称对应一个字符串。
type HeaderMap map[string]string

// WSMessage 是一条 WebSocket 消息。
type WSMessage struct {
	Ts     int64  `json:"ts"`
	Dir    string `json:"dir"`
	Size   int    `json:"size"`
	Text   string `json:"text,omitempty"`
	Binary bool   `json:"binary,omitempty"`
}

// Record 是一条捕获的流量记录。
type Record struct {
	ID              int64       `json:"id"`
	UUID            string      `json:"uuid,omitempty"`
	Ts              int64       `json:"ts"`
	Kind            string      `json:"kind"`
	Method          string      `json:"method"`
	URL             string      `json:"url"`
	Host            string      `json:"host"`
	Path            string      `json:"path"`
	Status          int         `json:"status"`
	StatusText      string      `json:"statusText"`
	HTTPVersion     string      `json:"httpVersion"`
	DurationMs      int64       `json:"durationMs"`
	ReqHeaders      HeaderMap   `json:"reqHeaders"`
	RespHeaders     HeaderMap   `json:"respHeaders"`
	ReqContentType  string      `json:"reqContentType"`
	RespContentType string      `json:"respContentType"`
	ReqBody         string      `json:"reqBody"`
	RespBody        string      `json:"respBody"`
	ReqSize         int64       `json:"reqSize"`
	RespSize        int64       `json:"respSize"`
	Error           string      `json:"error,omitempty"`
	Redacted        bool        `json:"redacted"`
	WSMessages      []WSMessage `json:"wsMessages,omitempty"`
	WSCloseCode     *int        `json:"wsCloseCode,omitempty"`
	// Partial 标记尚未归档的实时 WebSocket 更新。
	Partial bool `json:"-"`
}

// Clean 返回所有字符串均为合法 UTF-8 的副本。
//
// 记录保存请求和响应的原始字节，而二进制响应体
// （图片、字体、protobuf 或解压失败的 gzip）不是合法
// UTF-8。应用的 IPC 层使用 encoding/json/v2，它拒绝编码
// 这类字符串；GetFlow 随后失败，详情面板一直空白。在
// 存储边界做清洗，让每个读取方（IPC、导出、上报、Webhook）都拿到
// 可序列化的值。
func (r Record) Clean() Record {
	if r.ReqHeaders != nil {
		r.ReqHeaders = cleanHeaders(r.ReqHeaders)
	}
	if r.RespHeaders != nil {
		r.RespHeaders = cleanHeaders(r.RespHeaders)
	}
	if r.WSMessages != nil && !r.Partial {
		// 每条 WebSocket 消息都会发出一次 Partial 更新；在那里扫描
		// 全部历史会让长连接退化成平方复杂度。WebSocket
		// 文本在每条消息存储时就已清洗（mitm.WebSocketMessage），
		// 因此完整扫描只需在流程定稿时执行。
		msgs := make([]WSMessage, len(r.WSMessages))
		copy(msgs, r.WSMessages)
		for i := range msgs {
			msgs[i].Text = ToValidUTF8(msgs[i].Text)
		}
		r.WSMessages = msgs
	}
	r.UUID = ToValidUTF8(r.UUID)
	r.Kind = ToValidUTF8(r.Kind)
	r.Method = ToValidUTF8(r.Method)
	r.URL = ToValidUTF8(r.URL)
	r.Host = ToValidUTF8(r.Host)
	r.Path = ToValidUTF8(r.Path)
	r.StatusText = ToValidUTF8(r.StatusText)
	r.HTTPVersion = ToValidUTF8(r.HTTPVersion)
	r.ReqContentType = ToValidUTF8(r.ReqContentType)
	r.RespContentType = ToValidUTF8(r.RespContentType)
	r.ReqBody = ToValidUTF8(r.ReqBody)
	r.RespBody = ToValidUTF8(r.RespBody)
	r.Error = ToValidUTF8(r.Error)
	return r
}

// ToValidUTF8 用 U+FFFD 替换非法字节，使值可以编码为
// JSON（encoding/json/v2 会拒绝而非替换非法 UTF-8）。
func ToValidUTF8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

func cleanHeaders(h HeaderMap) HeaderMap {
	out := make(HeaderMap, len(h))
	for k, v := range h {
		out[ToValidUTF8(k)] = ToValidUTF8(v)
	}
	return out
}

// Summary 是发给列表视图的紧凑行数据。
type Summary struct {
	ID              int64  `json:"id"`
	Ts              int64  `json:"ts"`
	Kind            string `json:"kind"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Host            string `json:"host"`
	Path            string `json:"path"`
	Status          int    `json:"status"`
	DurationMs      int64  `json:"durationMs"`
	ReqSize         int64  `json:"reqSize"`
	RespSize        int64  `json:"respSize"`
	ReqContentType  string `json:"reqContentType"`
	RespContentType string `json:"respContentType"`
	Error           string `json:"error,omitempty"`
	Redacted        bool   `json:"redacted"`
	WSCount         int    `json:"wsCount,omitempty"`
}

func (r Record) Summary() Summary {
	return Summary{
		ID: r.ID, Ts: r.Ts, Kind: r.Kind, Method: r.Method, URL: r.URL,
		Host: r.Host, Path: r.Path, Status: r.Status, DurationMs: r.DurationMs,
		ReqSize: r.ReqSize, RespSize: r.RespSize,
		ReqContentType: r.ReqContentType, RespContentType: r.RespContentType,
		Error: r.Error, Redacted: r.Redacted, WSCount: len(r.WSMessages),
	}
}

// KnownMethods 是列表方法筛选里单独列出的方法；不在其中的方法
// 归入“其他”。
var KnownMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "WS"}

var knownMethodSet = func() map[string]bool {
	m := make(map[string]bool, len(KnownMethods))
	for _, method := range KnownMethods {
		m[method] = true
	}
	return m
}()

// IsKnownMethod 报告 method 是否属于 KnownMethods（忽略大小写与空白）。
func IsKnownMethod(method string) bool {
	return knownMethodSet[strings.ToUpper(strings.TrimSpace(method))]
}

// FlowQuery 过滤列表视图。
type FlowQuery struct {
	Q string `json:"q"`
	// Method 是旧的单选方法过滤，保留兼容；Methods 非空时忽略它。
	Method   string   `json:"method"`
	Methods  []string `json:"methods"`
	Other    bool     `json:"other"`
	Host     string   `json:"host"`
	Status   string   `json:"status"`
	Limit    int      `json:"limit"`
	Offset   int      `json:"offset"`
	BeforeID int64    `json:"beforeId,omitempty"`
}

// ListResult 是列表调用的返回值。
type ListResult struct {
	Total int       `json:"total"`
	Items []Summary `json:"items"`
}

// Stats 汇总内存中的记录。
type Stats struct {
	Total    int            `json:"total"`
	Bytes    int64          `json:"bytes"`
	ByHost   map[string]int `json:"byHost"`
	ByMethod map[string]int `json:"byMethod"`
}

// Status 是发给界面的代理/应用状态。
type Status struct {
	Running      bool   `json:"running"`
	Port         int    `json:"port"`
	Host         string `json:"host"`
	CaPath       string `json:"caPath"`
	CaCerPath    string `json:"caCerPath,omitempty"`
	CaReady      bool   `json:"caReady"`
	CaTrusted    bool   `json:"caTrusted"`
	CaTrustKnown bool   `json:"caTrustKnown"`
	// TLSRejects 统计客户端 "unknown certificate" 告警次数。
	// 非零表示目标应用不信任本 CA，
	// 即使代理正常，它的 HTTPS 请求也会在应用内失败。
	TLSRejects int64 `json:"tlsRejects"`
	// Tunnels 统计按原始 TCP 直通而非解密的 CONNECT 连接数
	// （非 HTTP 端口上的私有协议）。
	Tunnels       int    `json:"tunnels"`
	Error         string `json:"error,omitempty"`
	Pending       int    `json:"pending"`
	SystemProxy   bool   `json:"systemProxy"`
	SystemError   string `json:"systemError,omitempty"`
	CaServerURL   string `json:"caServerUrl,omitempty"`
	PACURL        string `json:"pacUrl,omitempty"`
	LANURL        string `json:"lanUrl,omitempty"`
	SocksRunning  bool   `json:"socksRunning"`
	SocksPort     int    `json:"socksPort"`
	Transparent   bool   `json:"transparent"`
	ListenHost    string `json:"listenHost"`
	Platform      string `json:"platform"`
	ConfigPath    string `json:"configPath,omitempty"`
	OutputDir     string `json:"outputDir,omitempty"`
	InterfaceAddr string `json:"interfaceAddr,omitempty"`
}

// InstallResult 是 CA 安装操作的返回值。
type InstallResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// ExportResult 是 JSONL/HAR 导出的返回值。
type ExportResult struct {
	OK      bool   `json:"ok"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message,omitempty"`
}

// UploadStatus 描述设置页显示的日志上报状态。
type UploadStatus struct {
	Enabled        bool   `json:"enabled"`
	URL            string `json:"url,omitempty"`
	LastAt         int64  `json:"lastAt,omitempty"`
	LastOK         bool   `json:"lastOk"`
	LastFiles      int    `json:"lastFiles"`
	LastBytes      int64  `json:"lastBytes"`
	Message        string `json:"message,omitempty"`
	PendingFiles   int    `json:"pendingFiles"`
	PendingBytes   int64  `json:"pendingBytes"`
	RecordCount    int    `json:"recordCount"`
	Uploading      bool   `json:"uploading,omitempty"`
	UploadingFiles int    `json:"uploadingFiles,omitempty"`
	// NextAt 是下一次按时间条件触发上报的 Unix 毫秒时间戳。
	NextAt int64 `json:"nextAt,omitempty"`
}

// UploadResult 是手动上报的返回值。
type UploadResult struct {
	OK      bool   `json:"ok"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Message string `json:"message,omitempty"`
}

// 上报触发方式，用于区分每次上报行为记录的原因。
const (
	UploadTriggerManual       = "manual"
	UploadTriggerInterval     = "interval"
	UploadTriggerSize         = "size"
	UploadTriggerIntervalSize = "interval+size"
	UploadTriggerRetry        = "retry"
)

// 单个归档在一次上报中的处理状态。
const (
	UploadFileStateSent     = "sent"
	UploadFileStateFiltered = "filtered"
	UploadFileStateFailed   = "failed"
)

// 上报记录在列表「上报结果」列中的状态：上报中 / 成功 / 失败。
const (
	UploadRecordStateUploading = "uploading"
	UploadRecordStateSuccess   = "success"
	UploadRecordStateFailed    = "failed"
)

// UploadRecordFile 是一次上报中涉及的本地归档文件及结果。
type UploadRecordFile struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SentBytes int64  `json:"sentBytes"`
	Status    string `json:"status"`
}

// UploadRecord 描述一个日志文件的上报行为记录（定时、大小阈值或手动触发）。
// 一次上报涉及多个文件时，每个文件各自写入一条记录。
type UploadRecord struct {
	ID      int64  `json:"id"`
	At      int64  `json:"at"`
	Trigger string `json:"trigger"`
	// Status 是记录结果：uploading / success / failed。
	Status string `json:"status,omitempty"`
	// DurationMs 是该文件从开始上报到处理结束所花的时间（毫秒）。
	DurationMs      int64              `json:"durationMs"`
	OK              bool               `json:"ok"`
	SentFiles       int                `json:"sentFiles"`
	SentBytes       int64              `json:"sentBytes"`
	ArchiveFiles    int                `json:"archiveFiles"`
	ArchiveBytes    int64              `json:"archiveBytes"`
	Files           []UploadRecordFile `json:"files"`
	Message         string             `json:"message,omitempty"`
	IntervalMinutes int                `json:"intervalMinutes,omitempty"`
	SizeMB          int                `json:"sizeMb,omitempty"`
}

// UploadRecordsResult 是设置页「上报日志记录」的一页数据。
type UploadRecordsResult struct {
	OK             bool           `json:"ok"`
	Records        []UploadRecord `json:"records"`
	Total          int            `json:"total"`
	Page           int            `json:"page"`
	PageSize       int            `json:"pageSize"`
	SuccessCount   int            `json:"successCount"`
	FilteredCount  int            `json:"filteredCount"`
	FailedCount    int            `json:"failedCount"`
	UploadingCount int            `json:"uploadingCount"`
	Message        string         `json:"message,omitempty"`
}

// UploadClearResult 是清除上报记录的结果。
type UploadClearResult struct {
	OK      bool   `json:"ok"`
	Removed int    `json:"removed"`
	Message string `json:"message,omitempty"`
}

// WebhookStatus 描述设置页显示的 Webhook 推送状态。
type WebhookStatus struct {
	Enabled  bool   `json:"enabled"`
	URL      string `json:"url,omitempty"`
	LastAt   int64  `json:"lastAt,omitempty"`
	LastOK   bool   `json:"lastOk"`
	Sent     int64  `json:"sent"`
	Failed   int64  `json:"failed"`
	Message  string `json:"message,omitempty"`
	QueueLen int    `json:"queueLen"`
}

// WebhookPayload 是每条记录 POST 的请求体。
type WebhookPayload struct {
	Curl   string            `json:"curl"`
	Data   string            `json:"data"`
	Header map[string]string `json:"header"`
}

// NetworkInfo 描述其他设备如何连接到本机。
type NetworkInfo struct {
	LocalIPs     []string `json:"localIps"`
	ProxyAddress string   `json:"proxyAddress"`
	CaServerURL  string   `json:"caServerUrl"`
	PACURL       string   `json:"pacUrl"`
	SocksAddress string   `json:"socksAddress"`
}

// ConfigView 是界面启动时读取的配置。
type ConfigView struct {
	Config     any    `json:"config"`
	ConfigPath string `json:"configPath"`
}
