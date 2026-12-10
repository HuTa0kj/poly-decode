package engine_test

import (
	"testing"

	"github.com/HuTa0kj/poly-decode/engine"
)

// engineSeeds cover the multi-layer chains the single-path strategy
// walks: Base64 wrapping percent-encoding, escaped escape sequences,
// entity-encoded entity references and hex feeding the URL decoder,
// plus plain inputs that dead-end immediately.
var engineSeeds = []string{
	"hello", "", "%41", "JTI1NDE=", "%25%34%31", "\\u005cu0041",
	"&amp;#65;", "0x25 0x34 0x31", "+ADw-script+AD4-", "aGVsbG8=",
	"MTIzNDU2Nzg=", "\\150\\151", "\x68\x69", "\xff\xfe", "====",
}

// sharedEngine is built once. Run keeps its per-run state in local
// structures, so one engine can serve every fuzz iteration.
var sharedEngine = engine.New(engine.DefaultConfig())

// FuzzEngineRun drives the full detect-and-decode pipeline over
// arbitrary input and asserts the resource bounds the engine
// promises: every run terminates with a final node, the node count
// stays within MaxNodes and the decode chain stays within MaxDepth.
func FuzzEngineRun(f *testing.F) {
	for _, s := range engineSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := sharedEngine.Run(data)
		if err != nil {
			return
		}
		if res.Root == nil || res.Final == nil {
			t.Fatal("run without a root or a final node")
		}
		if res.Nodes > sharedEngine.Config.MaxNodes {
			t.Fatalf("node count %d exceeds the limit of %d",
				res.Nodes, sharedEngine.Config.MaxNodes)
		}
		if len(res.Path()) > sharedEngine.Config.MaxDepth+1 {
			t.Fatalf("path length %d exceeds max depth %d",
				len(res.Path()), sharedEngine.Config.MaxDepth)
		}
	})
}
