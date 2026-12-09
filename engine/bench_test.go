// Benchmarks for the engine decode paths. The inputs are about 2 KB
// and wrapped in two encoding layers, so the cost of decoding
// dominates and the saving from reusing detection output is visible.
package engine_test

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/HuTa0kj/poly-decode/engine"
)

// benchBase64Input is a plain text payload of about 2 KB wrapped in
// base64 twice, so the engine walks a two-layer base64 chain.
var benchBase64Input = func() []byte {
	payload := bytes.Repeat([]byte("alert('xss');// <b>&amp;</b>\n"), 56)
	once := base64.StdEncoding.EncodeToString(payload)
	return []byte(base64.StdEncoding.EncodeToString([]byte(once)))
}()

// benchURLInput is about 2 KB of markup wrapped in percent-encoding
// twice, so both URL variants match at every layer.
var benchURLInput = func() []byte {
	s := strings.Repeat("<script>alert(1)</script>//", 76)
	return []byte(url.QueryEscape(url.QueryEscape(s)))
}()

func benchRun(b *testing.B, input []byte, graph bool) {
	cfg := engine.DefaultConfig()
	cfg.Trace = false
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var err error
		if graph {
			_, err = engine.NewGraph(cfg).Run(input)
		} else {
			_, err = engine.New(cfg).Run(input)
		}
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSinglePathBase64(b *testing.B) { benchRun(b, benchBase64Input, false) }
func BenchmarkGraphBase64(b *testing.B)      { benchRun(b, benchBase64Input, true) }
func BenchmarkSinglePathURL(b *testing.B)    { benchRun(b, benchURLInput, false) }
func BenchmarkGraphURL(b *testing.B)         { benchRun(b, benchURLInput, true) }
