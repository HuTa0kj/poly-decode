# PolyDecode

[English](README.md) | 简体中文

PolyDecode 是一个面向安全分析的编码识别与还原工具，用于还原经过多层编码的内容。自动识别输入的编码类型并逐层自动解码，当存在多种可行路径时，Decode Graph 引擎沿图多路径探索，给出每条路径的完整还原链。

## 功能

- 12 个解码器，覆盖 URL、Unicode 转义、HTML 实体、XML 实体、XML DTD 实体、HEX、八进制、Base64、UTF-7 九类编码
- 12 个配对检测器，按语法匹配、解码有效性、结果证据三个维度给出候选与置信度
- 单路径还原引擎与多路径 Decode Graph 引擎，支持深度、节点、输入与输出预算，带去重与环路防护
- 五种命令行模式，结果与诊断分流到标准输出与标准错误

## 安装

需要 Go 1.25 或更高版本：

```bash
go install github.com/HuTa0kj/poly-decode/cmd/polydecode@latest
```

## 快速开始

命令行参数：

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

常用示例：

```bash
# 指定单个解码器
polydecode -i 'SGVsbG8=' -t base64

# 多个解码器，逗号分隔
polydecode -i 'a+b%20c' -t url-query,url-path

# 全量尝试所有解码器
polydecode -i '%2B' -t all

# 检测模式，输出候选编码、置信度、证据与解码内容
polydecode -i '%2527' -t detect

# 自动还原，还原链输出到标准错误，最终内容输出到标准输出
polydecode -i '%2527' -t auto

# 多路径还原，输出每个去重终止结果的全部解码链与内容
polydecode -i 'a+b%20c' -t graph

# 长编码文本可从文件导入
polydecode -i xxx.txt -t auto

# 管道输入，-i 留空时从 stdin 读取
cat payload.txt | polydecode -t auto

# JSON 输出，诊断信息仍走 stderr，可直接对接 jq
polydecode -i '%2527' -t auto -j | jq -r '.output'
```

解码多重复杂编码的示例：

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

## 场景示例

`examples/` 收录了六个真实场景的示例载荷，每个文件一个载荷，用 `-i` 指向文件即可运行。以下输出均为真实运行结果，只截取了关键行。

| 场景 | 文件 | 演示内容 |
| --- | --- | --- |
| 多层 Base64 | nested-base64.txt | 三层 Base64 逐层剥离 |
| URL 双重编码 | double-url-encoding.txt | 双重百分号编码的 SQL 注入探测串 |
| 混合编码 | mixed-encoding.txt | Base64、HEX、Unicode 转义串在同一条还原链 |
| 歧义解码 | ambiguous-decoding.txt | 同一输入的两种合法解码被同时保留 |
| Web 载荷 | web-payload.txt | 双重编码的请求行还原出原始攻击内容 |
| UTF-7 XXE | utf7-xxe.txt | 整段 XML 载荷移位为 UTF-7，靠文档自带的编码声明通过检测 |

### 歧义解码：同一输入，两种合法解码

这正是 Decode Graph 的用武之地。`414243444546` 是一串普通数字，但它确实存在歧义：按 HEX 字节对读出 `ABCDEF`，按八进制（按 C 词法规则分组）读出 `!"#$%&`，两种读法没有对错之分。

`auto` 沿置信度最高的候选走，只报告一条链：

```text
layer 1: hex (confidence 0.70)
ABCDEF
```

`graph` 保留另一条路径，输出两个终止结果：

```text
1. [1 layer] hex
   ABCDEF
2. [1 layer] octal
   !"#$%&
```

`--tree` 直接画出分叉：

```text
414243444546  (input)
├── hex → ABCDEF
└── octal → !"#$%&
```

同一输入、两条解码路径：`auto` 默默选定了其中一条，`graph` 把两条都保留并展示。只看单链结果，第二种读法就被完全隐藏了。

### 多层 Base64

三层叠加的 Base64，每层剥掉一层：

```bash
polydecode -t auto -i examples/nested-base64.txt
```

```text
layer 1: base64 (confidence 0.85)
layer 2: base64 (confidence 0.85)
layer 3: base64 (confidence 0.85)
flag{triple_base64_ok}
```

### URL 双重编码

WAF 绕过风格的探测串，百分号编码了两遍，两层 URL 解码还原出原始注入测试：

```bash
polydecode -t auto -i examples/double-url-encoding.txt
```

```text
layer 1: url-query (confidence 0.80)
layer 2: url-query (confidence 0.80)
' OR '1'='1 --
```

### 混合编码

Base64、HEX、Unicode 转义各占同一条链的一层：

```bash
polydecode -t auto -i examples/mixed-encoding.txt
```

```text
layer 1: base64 (confidence 0.60)
layer 2: hex (confidence 0.70)
layer 3: unicode (confidence 0.85)
PolyDecode
```

### Web 载荷

query 参数被双重百分号编码的请求行。graph 模式还原出原始攻击，并列出收敛到同一内容的四种 query/path 路由组合：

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

整段 XML 载荷被移位成 UTF-7

```bash
polydecode -t auto -i examples/utf7-xxe.txt
```

```text
layer 1: utf7 (confidence 0.80)
<?xml version="1.0" encoding="UTF-7"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>
```

## 支持的编码

| 编码 | 解码器 | 形式与说明 |
| --- | --- | --- |
| URL 百分号编码 | url-query、url-path | query 模式把 + 解为空格，path 模式保留 + |
| Unicode 转义 | unicode | JSON 与 JavaScript 风格 \uXXXX，含代理对合并 |
| HTML 实体 | html | 命名实体与数字引用，按 HTML5 规则 |
| XML 实体 | xml | 五个预定义实体与数字引用，严格校验分号与小写 x |
| HEX | hex、hex-escape | 连续十六进制字节串（可带 0x 前缀与分隔符）与 \xNN 转义 |
| 八进制 | octal、octal-escape | 连续八进制数字串（按 C 词法规则分组）与 \NNN 转义 |
| Base64 | base64 | 标准与 URL 安全字母表、带填充与无填充，四种变体自动识别 |
| UTF-7 | utf7 | RFC 2152，含隐式终止与 modified base64 规则 |
| XML DTD 实体 | dtd-entity | 按文档内的 `<!ENTITY name "value">` 声明解析 `&name;` 引用 |

支持多种解码模式：

| 取值       | 行为                                   |
| ---------- | -------------------------------------- |
| 解码器名称 | 只用指定解码器解码一层，可逗号分隔多个 |
| all        | 全量尝试所有解码器                     |
| detect     | 输出候选编码、置信度、证据与解码内容   |
| auto       | 单路径自动逐层还原                     |
| graph      | 多路径还原，按内容共享节点并输出全部解码链 |

## 工作流程

分层结构如下：

```mermaid
flowchart LR
    CLI[cmd/polydecode] --> Runner[internal/runner]
    Runner --> Engine[engine 引擎]
    Runner --> Manual["解码器名称 / all / detect"]
    Engine --> Detector[detector 12 个检测器]
    Engine --> Decoder[decoder 12 个解码器]
    Manual --> Decoder
    Manual --> Detector
    Detector -. 一一配对 .-> Decoder
```

auto 模式每一层的处理循环：

```mermaid
flowchart TD
    A["当前层输入"] --> B["运行全部检测器"]
    B --> C["候选按置信度降序排序"]
    C --> D{"还有未尝试的候选？"}
    D -->|是| E["执行配对解码器"]
    E --> F{"无错误且输出有变化？"}
    F -->|是| G["输出成为下一层输入"]
    G --> H{"达到深度或预算限制？"}
    H -->|否| A
    H -->|是| Z["停止并记录原因"]
    F -->|否| D
    D -->|否| Z2["路径终止 dead-end"]
```

graph 模式的多路径探索：在每个节点尝试全部候选解码器，把探索过程记录为有向无环图。下面是一个真实载荷，把双重 URL 编码的 %2527 再套两层 Base64，候选解码器在每一层竞争，解出相同内容的路径收敛为共享节点：

```mermaid
flowchart TD
    N1["SlRJMU1qYz0=<br/>第 0 层 · 输入"] -->|"base64 · 0.85"| N2["JTI1Mjc=<br/>第 1 层"]
    N2 -->|"base64 · 0.85"| N3["%2527<br/>第 2 层"]
    N3 -->|"url-query · 0.80"| N4["%27<br/>第 3 层 · 共享"]
    N3 -->|"url-path · 0.80"| N4
    N4 -->|"url-query · 0.95"| N5["'<br/>第 4 层 · 终止"]
    N4 -->|"url-path · 0.95"| N5
```

graph 模式逐组列出到达每种终止内容的全部解码链——最短在前，其余以 alt 行列出，每组封顶 8 条，恢复出的内容在终端直连时以加粗绿色标出；JSON 输出携带相同 paths 字段并以 paths_truncated 标记截断。--tree 把探索过程画成一棵树：每行一步解码（终端直连时解码器名着色、括注信息暗淡），节点只展开一次，收敛点以 (= 节点号) 引用，叶子标注停止原因（loop、max-depth）。上面的载荷实际输出：

```
SlRJMU1qYz0=  (input)
└── base64 → JTI1Mjc=
    └── base64 → %2527
        ├── url-query → %27
        │   ├── url-query → '
        │   └── url-path → '  (= 5)
        └── url-path → %27  (= 4)
```

上面的解码链列表就是 graph 模式的默认视图；JSON 输出携带相同的 paths 字段，便于脚本处理。

## 作为库使用

安装：

```bash
go get github.com/HuTa0kj/poly-decode
```

命令行的 auto 与 graph 两种模式由 engine 包提供：engine.New 是单路径还原引擎，engine.NewGraph 是多路径 Decode Graph 引擎，命令行只是它们的封装。因此，你完全可以作为库去使用它。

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
	// 单个解码器
	res := (&decoder.Base64Decoder{}).Decode([]byte("SGVsbG8="))
	fmt.Println(string(res.Output), res.Changed)

	// 检测候选编码
	det := (&detector.Base64Detector{}).Detect([]byte("SGVsbG8="))
	fmt.Println(det.Encoding, det.Matched, det.Confidence)

	// 自动逐层还原，对应 -t auto。Config 字段可选：只写需要调整的预算，其余保持默认值
	cfg := engine.Config{MaxDepth: 8, MaxNodes: 512}
	out, _ := engine.New(cfg).Run([]byte("%2527"))
	fmt.Println(out.Decoders(), string(out.Output()))

	// 多路径还原，对应 -t graph，输出到每个去重终止内容的全部解码链，平行边计为不同链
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

