package decoder

import (
	"encoding/base64"
	"strings"
)

// Base64Decoder decodes Base64 data in the standard and URL safe
// alphabets, both padded and raw (unpadded). Whitespace inside the
// input is ignored so that wrapped Base64 from logs still decodes.
// The matched variant is recorded in the metadata under "variant".
type Base64Decoder struct{}

func (d *Base64Decoder) Name() string { return "base64" }

func (d *Base64Decoder) Decode(input []byte) Result {
	s := string(input)
	stripped := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if stripped == "" {
		return unchanged(input, nil)
	}
	meta := map[string]any{}
	if stripped != s {
		addNote(meta, "whitespace inside the input was ignored")
	}

	// Pick the alphabet from the input characters, then try the
	// padding form first that matches the presence of "=".
	first, second := base64.StdEncoding, base64.URLEncoding
	firstRaw, secondRaw := base64.RawStdEncoding, base64.RawURLEncoding
	firstName, secondName := "std", "url"
	if hasURL := strings.ContainsAny(stripped, "-_"); hasURL && !strings.ContainsAny(stripped, "+/") {
		first, second = base64.URLEncoding, base64.StdEncoding
		firstRaw, secondRaw = base64.RawURLEncoding, base64.RawStdEncoding
		firstName, secondName = "url", "std"
	}
	type variant struct {
		name string
		enc  *base64.Encoding
	}
	var variants []variant
	if strings.Contains(stripped, "=") {
		variants = []variant{
			{firstName, first},
			{secondName, second},
			{"raw-" + firstName, firstRaw},
			{"raw-" + secondName, secondRaw},
		}
	} else {
		variants = []variant{
			{"raw-" + firstName, firstRaw},
			{"raw-" + secondName, secondRaw},
			{firstName, first},
			{secondName, second},
		}
	}

	var firstErr error
	for _, v := range variants {
		output, err := v.enc.DecodeString(stripped)
		if err == nil {
			meta["variant"] = v.name
			return decoded(input, output, meta)
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return unchanged(input, firstErr)
}
