// Package decoder provides standalone decoders for common encoding
// formats. Each decoder handles exactly one format: it takes input
// bytes, decodes them, and returns the output bytes plus a flag
// telling whether anything changed. Decoders are stateless and safe
// for concurrent use.
//
// Decoders never assume the input or output is a UTF-8 string: HEX,
// Base64 and UTF-7 decoding can produce arbitrary bytes.
package decoder

import (
	"bytes"
	"fmt"
	"sync"
	"unicode/utf8"
)

// Result is the unified return value of every decoder.
type Result struct {
	// Output holds the decoded bytes. It equals the input when Error is
	// set or when nothing was decoded.
	Output []byte
	// Changed reports whether Output differs from the input bytes.
	Changed bool
	// Error is set when the input fails strict validation for the
	// decoder's format. In that case Output is the unchanged input and
	// Changed is false.
	Error error
	// Metadata carries optional details: the matched sub-format
	// ("variant"), whether a separated notation was used ("separated"),
	// soft warnings ("notes") and whether the output is not valid
	// UTF-8 ("binary").
	Metadata map[string]any
}

// Decoder decodes input bytes of exactly one encoding format.
type Decoder interface {
	// Name returns the decoder identifier, e.g. "url-query".
	Name() string
	// Decode decodes input and returns the unified result.
	Decode(input []byte) Result
}

// unchanged returns a result that reports no successful decoding.
func unchanged(input []byte, err error) Result {
	return Result{Output: input, Changed: false, Error: err}
}

// decoded returns a result for a decode attempt that produced output.
func decoded(input, output []byte, meta map[string]any) Result {
	if meta == nil {
		meta = map[string]any{}
	}
	if !utf8.Valid(output) {
		meta["binary"] = true
	}
	return Result{
		Output:   output,
		Changed:  !bytes.Equal(input, output),
		Metadata: meta,
	}
}

// addNote appends a soft warning to a metadata map.
func addNote(meta map[string]any, format string, args ...any) {
	notes, _ := meta["notes"].([]string)
	notes = append(notes, fmt.Sprintf(format, args...))
	meta["notes"] = notes
}

// MetaInt reads an integer counter from a result's metadata. Decoders
// record structured counters under fixed keys — "malformed_escapes",
// "lone_surrogates", "ill_formed_sequences" and "unknown_entities" —
// so that callers can react to them without matching note text.
// Absent keys and other types read as zero.
func MetaInt(meta map[string]any, key string) int {
	if v, ok := meta[key].(int); ok {
		return v
	}
	return 0
}

// Registry holds decoder instances by name.
type Registry struct {
	items  []Decoder
	byName map[string]Decoder
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byName: make(map[string]Decoder)}
}

// Register adds a decoder. It returns an error when the name is empty
// or already taken.
func (r *Registry) Register(d Decoder) error {
	if d == nil {
		return fmt.Errorf("decoder is nil")
	}
	name := d.Name()
	if name == "" {
		return fmt.Errorf("decoder name is empty")
	}
	if _, ok := r.byName[name]; ok {
		return fmt.Errorf("decoder %q already registered", name)
	}
	r.items = append(r.items, d)
	r.byName[name] = d
	return nil
}

// MustRegister adds a decoder and panics on error. It is meant for
// built-in decoders where a duplicate name is a programming error.
func (r *Registry) MustRegister(d Decoder) {
	if err := r.Register(d); err != nil {
		panic(err)
	}
}

// Get looks up a decoder by name.
func (r *Registry) Get(name string) (Decoder, bool) {
	d, ok := r.byName[name]
	return d, ok
}

// All returns every registered decoder in registration order.
func (r *Registry) All() []Decoder {
	return r.items
}

// Default returns a registry preloaded with all built-in decoders.
// The registry is built once and shared between callers; it must be
// treated as read-only, since registering into it would affect every
// user of the default set.
func Default() *Registry {
	defaultOnce.Do(func() {
		defaultRegistry = NewRegistry()
		for _, d := range []Decoder{
			&URLQueryDecoder{},
			&URLPathDecoder{},
			&UnicodeDecoder{},
			&HTMLDecoder{},
			&XMLDecoder{},
			&HexDecoder{},
			&HexEscapeDecoder{},
			&OctalDecoder{},
			&OctalEscapeDecoder{},
			&Base64Decoder{},
			&UTF7Decoder{},
			&DTDEntityDecoder{},
		} {
			defaultRegistry.MustRegister(d)
		}
	})
	return defaultRegistry
}

var (
	defaultOnce     sync.Once
	defaultRegistry *Registry
)
