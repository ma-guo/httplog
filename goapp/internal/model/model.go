package model

import "strings"

// HeaderMap keeps HTTP headers in the shape the frontend and HAR export
// expect: one string per header name.
type HeaderMap map[string]string

// WSMessage is one WebSocket message.
type WSMessage struct {
	Ts     int64  `json:"ts"`
	Dir    string `json:"dir"`
	Size   int    `json:"size"`
	Text   string `json:"text,omitempty"`
	Binary bool   `json:"binary,omitempty"`
}

// Record is one captured flow.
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
	// Partial marks a live WebSocket update that is not archived yet.
	Partial bool `json:"-"`
}

// Clean returns a copy whose strings are valid UTF-8.
//
// Records hold the raw bytes of requests and responses, and binary bodies
// (images, fonts, protobuf, or gzip that failed to decode) are not valid
// UTF-8. The app's IPC layer uses encoding/json/v2, which refuses to encode
// such strings; GetFlow then fails and the detail panel stays empty. Sanitize
// at the store boundary so every reader (IPC, export, upload, webhook) gets a
// value it can serialize.
func (r Record) Clean() Record {
	if r.ReqHeaders != nil {
		r.ReqHeaders = cleanHeaders(r.ReqHeaders)
	}
	if r.RespHeaders != nil {
		r.RespHeaders = cleanHeaders(r.RespHeaders)
	}
	if r.WSMessages != nil && !r.Partial {
		// Partial updates are emitted for every WebSocket message; scanning the
		// whole history there would make a long socket quadratic. WebSocket
		// text is sanitized when each message is stored (mitm.WebSocketMessage),
		// so the full pass only needs to run when the flow finalizes.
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

// ToValidUTF8 replaces invalid bytes with U+FFFD so the value can be encoded
// as JSON (encoding/json/v2 rejects invalid UTF-8 instead of replacing it).
func ToValidUTF8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

func cleanHeaders(h HeaderMap) HeaderMap {
	out := make(HeaderMap, len(h))
	for k, v := range h {
		out[ToValidUTF8(k)] = ToValidUTF8(v)
	}
	return out
}

// Summary is the compact row sent to the list view.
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

// FlowQuery filters the list view.
type FlowQuery struct {
	Q        string `json:"q"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Status   string `json:"status"`
	Limit    int    `json:"limit"`
	Offset   int    `json:"offset"`
	BeforeID int64  `json:"beforeId,omitempty"`
}

// ListResult is returned by list calls.
type ListResult struct {
	Total int       `json:"total"`
	Items []Summary `json:"items"`
}

// Stats summarizes the in-memory records.
type Stats struct {
	Total    int            `json:"total"`
	Bytes    int64          `json:"bytes"`
	ByHost   map[string]int `json:"byHost"`
	ByMethod map[string]int `json:"byMethod"`
}

// Status is the proxy/app status sent to the UI.
type Status struct {
	Running      bool   `json:"running"`
	Port         int    `json:"port"`
	Host         string `json:"host"`
	CaPath       string `json:"caPath"`
	CaCerPath    string `json:"caCerPath,omitempty"`
	CaReady      bool   `json:"caReady"`
	CaTrusted    bool   `json:"caTrusted"`
	CaTrustKnown bool   `json:"caTrustKnown"`
	// TLSRejects counts client-side "unknown certificate" alerts. A non-zero
	// value means the target app does not trust the CA, so every HTTPS request
	// fails inside the app even though the proxy is healthy.
	TLSRejects int64 `json:"tlsRejects"`
	// Tunnels counts CONNECT connections relayed as raw TCP instead of being
	// decrypted (private protocols on non-HTTP ports).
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

// InstallResult is returned by CA installation.
type InstallResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// ExportResult is returned by JSONL/HAR export.
type ExportResult struct {
	OK      bool   `json:"ok"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message,omitempty"`
}

// UploadStatus describes the log reporting state shown in the settings page.
type UploadStatus struct {
	Enabled      bool   `json:"enabled"`
	URL          string `json:"url,omitempty"`
	LastAt       int64  `json:"lastAt,omitempty"`
	LastOK       bool   `json:"lastOk"`
	LastFiles    int    `json:"lastFiles"`
	LastBytes    int64  `json:"lastBytes"`
	Message      string `json:"message,omitempty"`
	PendingFiles int    `json:"pendingFiles"`
	PendingBytes int64  `json:"pendingBytes"`
}

// UploadResult is returned by a manual report.
type UploadResult struct {
	OK      bool   `json:"ok"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Message string `json:"message,omitempty"`
}

// WebhookStatus describes the webhook push state shown in the settings page.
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

// WebhookPayload is the body POSTed for every recorded flow.
type WebhookPayload struct {
	Curl   string            `json:"curl"`
	Data   string            `json:"data"`
	Header map[string]string `json:"header"`
}

// NetworkInfo describes how other devices can reach this machine.
type NetworkInfo struct {
	LocalIPs     []string `json:"localIps"`
	ProxyAddress string   `json:"proxyAddress"`
	CaServerURL  string   `json:"caServerUrl"`
	PACURL       string   `json:"pacUrl"`
	SocksAddress string   `json:"socksAddress"`
}

// ConfigView is what the UI reads at startup.
type ConfigView struct {
	Config     any    `json:"config"`
	ConfigPath string `json:"configPath"`
}
