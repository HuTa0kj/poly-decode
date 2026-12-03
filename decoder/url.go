package decoder

import "net/url"

// URLQueryDecoder decodes percent-encoding with query semantics:
// "%XX" is unescaped and "+" becomes a space.
type URLQueryDecoder struct{}

func (d *URLQueryDecoder) Name() string { return "url-query" }

func (d *URLQueryDecoder) Decode(input []byte) Result {
	output, err := url.QueryUnescape(string(input))
	if err != nil {
		return unchanged(input, err)
	}
	return decoded(input, []byte(output), nil)
}

// URLPathDecoder decodes percent-encoding with path semantics:
// "%XX" is unescaped while "+" is kept as a literal plus.
type URLPathDecoder struct{}

func (d *URLPathDecoder) Name() string { return "url-path" }

func (d *URLPathDecoder) Decode(input []byte) Result {
	output, err := url.PathUnescape(string(input))
	if err != nil {
		return unchanged(input, err)
	}
	return decoded(input, []byte(output), nil)
}
