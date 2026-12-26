module github.com/ma-guo/ec-recorder

go 1.27.3

require (
	github.com/egoist/mygo v0.10.0
	github.com/gorilla/websocket v1.5.3
	github.com/lqqyt2423/go-mitmproxy v1.9.6
	github.com/sirupsen/logrus v1.9.4
	golang.org/x/sys v0.49.0
	golang.org/x/text v0.43.0
	gopkg.in/yaml.v3 v3.0.1
)

replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy

require (
	github.com/andybalholm/brotli v1.2.1 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/golang/groupcache v0.0.0-20210331224755-41bb18bfe9da // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/klauspost/compress v1.18.6 // indirect
	golang.org/x/net v0.61.0 // indirect
)
