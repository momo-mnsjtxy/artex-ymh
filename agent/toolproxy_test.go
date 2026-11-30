package agent

// toolproxy_test.go：出网工具的出口注入——代理要真的进 Transport、CA 要真的进
// 信任链，captcha 在调用方没给 --proxy 时要跟随本 run 的出口（否则验证流量直连，
// 与后续会话不是同一出口身份）。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestToolTransportUsesProxy(t *testing.T) {
	c := toolHTTPClient("http://127.0.0.1:18080", "", 0)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("代理未装进 Transport: %#v", c.Transport)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	u, err := tr.Proxy(req)
	if err != nil || u == nil || u.Host != "127.0.0.1:18080" {
		t.Fatalf("Proxy 返回不符: %v %v", u, err)
	}
}

func TestToolTransportNoProxyStaysDirect(t *testing.T) {
	tr := toolHTTPClient("", "", 0).Transport.(*http.Transport)
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if u, err := tr.Proxy(req); err != nil || u != nil {
		t.Fatalf("空代理应直连: %v %v", u, err)
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil {
		t.Fatalf("空 CA 不应设自定义根证书")
	}
}

// writeTestCA 落一张真自签证书：AppendCertsFromPEM 只认能解析的 DER，手打 base64 不行。
func writeTestCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "artex-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolTransportTrustsCACert(t *testing.T) {
	tr := toolHTTPClient("", writeTestCA(t), 0).Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatalf("CA 未进信任链")
	}
	// 读不出的 CA 不能炸，也不能留下半边配置。
	tr2 := toolHTTPClient("", filepath.Join(t.TempDir(), "missing.pem"), 0).Transport.(*http.Transport)
	if tr2.TLSClientConfig != nil && tr2.TLSClientConfig.RootCAs != nil {
		t.Fatalf("缺失 CA 应退回系统根证书")
	}
}

func TestCaptchaFollowsRunProxy(t *testing.T) {
	setupCaptcha(t)
	// 假二进制把收到的参数原样打回，以便断言 --proxy 是否被注入。
	t.Setenv("ARTEX_CFSOLVE_PATH", fakeCFSolve(t, `echo "$@"`))

	ts := NewToolSet(nil, "")
	ts.SetProxy("http://127.0.0.1:19090", "")
	res, err := ts.captchaSolveTool().Call(context.Background(), json.RawMessage(
		`{"url":"https://example.com/login","sitekey":"SK"}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !strings.Contains(res.Flatten(), "--proxy http://127.0.0.1:19090") {
		t.Fatalf("未跟随本 run 出口:\n%s", res.Flatten())
	}

	// 显式 proxy 优先于 run 出口。
	res2, err := ts.captchaSolveTool().Call(context.Background(), json.RawMessage(
		`{"url":"https://example.com/login","sitekey":"SK","proxy":"socks5h://127.0.0.1:1080"}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	out := res2.Flatten()
	if !strings.Contains(out, "--proxy socks5h://127.0.0.1:1080") || strings.Contains(out, "19090") {
		t.Fatalf("显式代理未优先:\n%s", out)
	}
}
