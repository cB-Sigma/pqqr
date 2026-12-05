//go:build js && wasm

// Command wasm is pqqr's verifier for the browser: the web page fetches and
// keeps subtrees, and this checks codes against them, with the same code as
// the pqqr command.
package main

import (
	"encoding/base64"
	"syscall/js"
	"unicode/utf8"

	"github.com/cB-Sigma/pqqr"
)

func main() {
	js.Global().Set("pqqrParse", js.FuncOf(parse))
	js.Global().Set("pqqrVerify", js.FuncOf(verify))
	js.Global().Set("pqqrParseKey", js.FuncOf(parseKey))
	select {}
}

func errObj(err error) any { return map[string]any{"error": err.Error()} }

// parse(text) returns {origin, index, start, end, path} or {error}.
func parse(_ js.Value, args []js.Value) any {
	c, err := pqqr.ParseText(args[0].String())
	if err != nil {
		return errObj(err)
	}
	return map[string]any{
		"origin": c.Origin, "index": float64(c.Index), "start": float64(c.Start), "end": float64(c.End),
		"path": pqqr.SubtreePath(c.Start, c.End),
	}
}

// parseKey(vkey) returns {name} or {error}.
func parseKey(_ js.Value, args []js.Value) any {
	v, err := pqqr.ParseVerifier(args[0].String())
	if err != nil {
		return errObj(err)
	}
	return map[string]any{"name": v.Name()}
}

// verify(text, vkey, witnesses (array of vkeys), quorum, subtreeNote)
// returns {payload, payloadBase64, text: bool} or {error}.
func verify(_ js.Value, args []js.Value) any {
	c, err := pqqr.ParseText(args[0].String())
	if err != nil {
		return errObj(err)
	}
	issuer, err := pqqr.ParseVerifier(args[1].String())
	if err != nil {
		return errObj(err)
	}
	p := &pqqr.Policy{Issuer: issuer, Quorum: args[3].Int()}
	for i := range args[2].Length() {
		w, err := pqqr.ParseVerifier(args[2].Index(i).String())
		if err != nil {
			return errObj(err)
		}
		p.Witnesses = append(p.Witnesses, w)
	}
	if err := pqqr.VerifyCode(c, p, []byte(args[4].String())); err != nil {
		return errObj(err)
	}
	return map[string]any{
		"payload":       string(c.Payload),
		"payloadBase64": base64.StdEncoding.EncodeToString(c.Payload),
		"text":          utf8.Valid(c.Payload),
		"origin":        c.Origin,
		"index":         float64(c.Index),
	}
}
