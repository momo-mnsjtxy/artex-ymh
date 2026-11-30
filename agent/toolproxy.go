package agent

// 出网工具的 HTTP 客户端：让 temp_email / captcha_solve 这类自带客户端的工具走与
// Bash/WebFetch 相同的出口（记录 MITM 或全局代理），并把 MITM CA 加进信任链——否则
// 经 MITM 重签的 TLS 会被标准库验签失败。空代理 = 直连（与改造前一致）。
//
// 注意：这里只服务「工具自己发起的请求」。外部二进制（cfsolve）由调用方把 addProxy
// 结果拼成 --proxy 参数，效果等同。

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"time"
)

// toolTransport 按代理设置构造 Transport；caCert 为空或读不出时退回系统根证书。
func toolTransport(proxyAddr, caCert string) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxyAddr != "" {
		if u, err := url.Parse(proxyAddr); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	if caCert != "" {
		if pem, err := os.ReadFile(caCert); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	return tr
}

// toolHTTPClient 是出网工具统一取客户端的入口：代理 + CA 一次装好。
func toolHTTPClient(proxyAddr, caCert string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: toolTransport(proxyAddr, caCert)}
}
