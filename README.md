# PolyDecode

English | [简体中文](README.zh-CN.md)

PolyDecode is a tool for identifying and reversing encodings, designed for security analysis to recover content that has undergone multiple layers of encoding. It automatically detects the encoding type of the input and performs decoding layer by layer. When multiple potential decoding paths exist, the "Decode Graph" engine explores these paths, providing the complete recovery chain for each one.

## Features

- 12 decoders covering 9 encoding families: URL, Unicode escapes, HTML entities, XML entities, XML DTD entities, HEX, octal, Base64, and UTF-7
- 12 paired detectors that score candidates along three dimensions: syntax match, decode validity, and result evidence
- A single-path decoding engine and a multi-path Decode Graph engine with depth, node, input, and output budgets, plus deduplication and loop protection
- Five command-line modes, with results and diagnostics split between stdout and stderr

## Installation

Requires Go 1.25 or later:

```bash
go install github.com/HuTa0kj/poly-decode/cmd/polydecode@latest
```

## Quick Start

Command-line flags:

```
INPUT:
   -i, -input string  input text, a file path to read it from, or empty to read stdin

DECODER:
   -t, -decoder string  decoders to apply, comma separated, 'all', 'detect', 'auto' or 'graph'

LIMIT:
   -l, -limit int  max decode depth for auto mode (default 12)
   -max-input-size int  input size budget in bytes for auto and graph modes (default 1048576)
   -max-nodes int  max decode nodes for auto and graph modes (default 256)
   -max-total-output int  cumulative decode output budget in bytes for auto and graph modes (default 4194304)

DEBUG:
   -d, -debug

OUTPUT:
   -j, -json  write results as JSON to stdout, diagnostics stay on stderr
   -tr, -tree  graph mode: draw the decode graph as a tree instead of the chain listing

VERSION:
   -version  display version and exit
```

Common examples:

```bash
# Use a single decoder
polydecode -i 'SGVsbG8=' -t base64

# Multiple decoders, comma-separated
polydecode -i 'a+b%20c' -t url-query,url-path

# Try all decoders
polydecode -i '%2B' -t all

# Detect mode: candidate encodings, confidence, evidence, and decoded content
polydecode -i '%2527' -t detect

# Auto decoding: the decoding chain goes to stderr, the final content to stdout
polydecode -i '%2527' -t auto

# Graph decoding: prints each deduplicated terminal result with its decode chains and content
polydecode -i 'a+b%20c' -t graph

# Long encoded text can be imported from a file
polydecode -i xxx.txt -t auto

# Pipe input: with -i left empty the payload is read from stdin
cat payload.txt | polydecode -t auto

# JSON output for jq and automation, diagnostics stay on stderr
polydecode -i '%2527' -t auto -j | jq -r '.output'
```

Example of decoding multiple layers of complex encodings:

```bash
polydecode -t graph -i ./examples/payload.txt

    ____        __      ____                      __
   / __ \____  / /_  __/ __ \___  _________  ____/ /__
  / /_/ / __ \/ / / / / / / / _ \/ ___/ __ \/ __  / _ \
 / ____/ /_/ / / /_/ / /_/ /  __/ /__/ /_/ / /_/ /  __/
/_/    \____/_/\__, /_____/\___/\___/\____/\__,_/\___/
              /____/                                       

1. [6 layers] hex → hex → hex → hex → base64 → unicode
   Congratulations on deciphering this text.
[INF] [2026-12-03 11:28:03] graph: 7 nodes, 6 edges, 1 distinct outputs
[INF] [2026-12-03 11:28:03] decode took 0.640ms
[INF] [2026-12-03 11:28:03] Task Completed
```

## Worked Examples

`examples/` contains payloads for six real-world scenarios, one payload per file; point `-i` at a file to run an example. The outputs below are real, trimmed to the lines that matter.

| Scenario | File | Demonstrates |
| --- | --- | --- |
| Nested Base64 | nested-base64.txt | three Base64 layers peeled one at a time |
| Double URL Encoding | double-url-encoding.txt | a double percent-encoded SQL injection probe |
| Mixed Encoding | mixed-encoding.txt | Base64, HEX and Unicode escapes in one chain |
| Ambiguous Decoding | ambiguous-decoding.txt | one input with two legal decodings, both kept |
| Web Payload | web-payload.txt | a double-encoded request line restored to the original attack |
| UTF-7 XXE | utf7-xxe.txt | a whole XML payload shifted into UTF-7, detected through its own charset declaration |

### Ambiguous Decoding: one input, two legal decodings

This is the case the Decode Graph exists for. `414243444546` is a plain digit string, yet it is genuinely ambiguous: read as HEX byte pairs it spells `ABCDEF`, and read as octal — grouped the way a C lexer groups escapes — it spells `!"#$%&`. Neither reading is more correct than the other.

`auto` follows the highest-confidence candidate and reports a single chain:

```text
layer 1: hex (confidence 0.70)
ABCDEF
```

`graph` keeps the alternative path and reports both terminals:

```text
1. [1 layer] hex
   ABCDEF
2. [1 layer] octal
   !"#$%&
```

`--tree` draws the fork directly:

```text
414243444546  (input)
├── hex → ABCDEF
└── octal → !"#$%&
```

Same input, two decode paths: `auto` silently commits to one, `graph` preserves and displays both. A single-chain result would have hidden the second reading entirely.

### Nested Base64

Three stacked Base64 layers, peeled one layer per step:

```bash
polydecode -t auto -i examples/nested-base64.txt
```

```text
layer 1: base64 (confidence 0.85)
layer 2: base64 (confidence 0.85)
layer 3: base64 (confidence 0.85)
flag{triple_base64_ok}
```

### Double URL Encoding

A WAF-bypass style probe, percent-encoded twice; two URL layers restore the original injection test:

```bash
polydecode -t auto -i examples/double-url-encoding.txt
```

```text
layer 1: url-query (confidence 0.80)
layer 2: url-query (confidence 0.80)
' OR '1'='1 --
```

### Mixed Encoding

Base64, HEX and Unicode escapes each take one layer of the same chain:

```bash
polydecode -t auto -i examples/mixed-encoding.txt
```

```text
layer 1: base64 (confidence 0.60)
layer 2: hex (confidence 0.70)
layer 3: unicode (confidence 0.85)
PolyDecode
```

### Web Payload

A request line whose query value is double percent-encoded. Graph mode restores the original attack and lists the four query/path route combinations that converge on it:

```bash
polydecode -t graph -i examples/web-payload.txt
```

```text
1. [2 layers, 4 paths] url-query → url-query
   alt: url-query → url-path
   alt: url-path → url-query
   alt: url-path → url-path
   GET /product?id=1' UNION SELECT username, password FROM users-- HTTP/1.1
```

### UTF-7 XXE

A whole XML payload shifted into UTF-7

```bash
polydecode -t auto -i examples/utf7-xxe.txt
```

```text
layer 1: utf7 (confidence 0.80)
<?xml version="1.0" encoding="UTF-7"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>
```

## Supported Encodings

| Encoding | Decoders | Form and notes |
| --- | --- | --- |
| URL percent-encoding | url-query, url-path | query mode decodes + as a space, path mode keeps + as-is |
| Unicode escapes | unicode | JSON and JavaScript style \uXXXX, including surrogate pair joining |
| HTML entities | html | named entities and numeric references, per HTML5 rules |
| XML entities | xml | the five predefined entities and numeric references, with strict semicolon and lowercase x validation |
| HEX | hex, hex-escape | contiguous hex byte strings (optional 0x prefix and separators) and \xNN escapes |
| Octal | octal, octal-escape | contiguous octal digit strings (grouped by C lexing rules) and \NNN escapes |
| Base64 | base64 | standard and URL-safe alphabets, with and without padding; all four variants auto-recognized |
| UTF-7 | utf7 | RFC 2152, including implicit termination and modified base64 rules |
| XML DTD entities | dtd-entity | resolves &name; references against <!ENTITY name "value"> declarations in the document |

Supported decoding modes:

| Value | Behavior |
| --- | --- |
| decoder name | decode one layer with the given decoder, several may be comma-separated |
| all | try every decoder |
| detect | print candidate encodings, confidence, evidence, and decoded content |
| auto | single-path automatic layer-by-layer decoding |
| graph | multi-path decoding that shares nodes by content and reports every chain per result |

## How It Works

The layered structure:

```mermaid
flowchart LR
    CLI[cmd/polydecode] --> Runner[internal/runner]
    Runner --> Engine[engine]
    Runner --> Manual["decoder names / all / detect"]
    Engine --> Detector[12 detectors]
    Engine --> Decoder[12 decoders]
    Manual --> Decoder
    Manual --> Detector
    Detector -. one-to-one pairing .-> Decoder
```

The per-layer processing loop of auto mode:

```mermaid
flowchart TD
    A["Current layer input"] --> B["Run all detectors"]
    B --> C["Sort candidates by confidence, descending"]
    C --> D{"Untried candidates left?"}
    D -->|Yes| E["Run the paired decoder"]
    E --> F{"No error and output changed?"}
    F -->|Yes| G["Output becomes the next layer's input"]
    G --> H{"Depth or budget limit reached?"}
    H -->|No| A
    H -->|Yes| Z["Stop and record the reason"]
    F -->|No| D
    D -->|No| Z2["Path terminates as dead-end"]
```

Multi-path exploration in graph mode: every candidate decoder is tried at each node, and the whole exploration is recorded as a directed acyclic graph. Below is a real payload — %2527 double-URL-encoded, then wrapped in two layers of Base64. Candidate decoders compete at every layer, and paths that produce the same content converge into a shared node:

```mermaid
flowchart TD
    N1["SlRJMU1qYz0=<br/>Layer 0 · input"] -->|"base64 · 0.85"| N2["JTI1Mjc=<br/>Layer 1"]
    N2 -->|"base64 · 0.85"| N3["%2527<br/>Layer 2"]
    N3 -->|"url-query · 0.80"| N4["%27<br/>Layer 3 · shared"]
    N3 -->|"url-path · 0.80"| N4
    N4 -->|"url-query · 0.95"| N5["'<br/>Layer 4 · terminal"]
    N4 -->|"url-path · 0.95"| N5
```

Graph mode lists every decode chain that reaches each distinct terminal content — shortest first, the rest as alt lines, capped at 8 paths per output, with the recovered content highlighted on an interactive terminal. JSON carries the same paths plus a paths_truncated flag. --tree draws the exploration as a tree instead: one line per decode step (decoder names colored and markers dimmed on an interactive terminal), nodes expanded once with (= N) references for convergence points, leaves marked with the stop reason (loop, max-depth). The payload above prints as:

```
SlRJMU1qYz0=  (input)
└── base64 → JTI1Mjc=
    └── base64 → %2527
        ├── url-query → %27
        │   ├── url-query → '
        │   └── url-path → '  (= 5)
        └── url-path → %27  (= 4)
```

The chain listing above is the default graph view; JSON carries the same paths for scripting.

## Use as a Library

Install:

```bash
go get github.com/HuTa0kj/poly-decode
```

The auto and graph CLI modes are provided by the engine package: engine.New is the single-path decoding engine and engine.NewGraph is the multi-path Decode Graph engine — the command line is just a wrapper around them. You can therefore use it as a library outright.

```go
package main

import (
	"fmt"
	"strings"

	"github.com/HuTa0kj/poly-decode/decoder"
	"github.com/HuTa0kj/poly-decode/detector"
	"github.com/HuTa0kj/poly-decode/engine"
)

func main() {
	// Single decoder
	res := (&decoder.Base64Decoder{}).Decode([]byte("SGVsbG8="))
	fmt.Println(string(res.Output), res.Changed)

	// Detect candidate encodings
	det := (&detector.Base64Detector{}).Detect([]byte("SGVsbG8="))
	fmt.Println(det.Encoding, det.Matched, det.Confidence)

	// Automatic layer-by-layer decoding, same as -t auto. Config
	// fields are optional: only the budgets to adjust need to be set,
	// the rest keep their defaults.
	cfg := engine.Config{MaxDepth: 8, MaxNodes: 512}
	out, _ := engine.New(cfg).Run([]byte("%2527"))
	fmt.Println(out.Decoders(), string(out.Output()))

	// Multi-path decoding, same as -t graph; every decode chain per
	// deduplicated terminal content, parallel edges included
	g, _ := engine.NewGraph(engine.DefaultConfig()).Run([]byte("a+b%20c"))
	for i, group := range g.OutputGroups() {
		for _, p := range g.Graph.AllPaths(group[0], 8) {
			var chain []string
			for _, e := range p {
				chain = append(chain, e.Decoder)
			}
			fmt.Printf("%d. %s\n   %s\n", i+1, strings.Join(chain, " → "), group[0].Output)
		}
	}
}
```

