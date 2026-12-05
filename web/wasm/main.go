//go:build js && wasm

// Command wasm is pqqr compiled to WebAssembly, for the web page and the npm
// package: the same Go code as the pqqr command checks and issues codes. The
// JavaScript side does the fetching and the keeping; this sets one global,
// __pqqr, an object of functions that return {error} rather than throw.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"syscall/js"
	"time"
	"unicode/utf8"

	"github.com/cB-Sigma/pqqr"
)

func main() {
	api := map[string]any{
		"parse":       js.FuncOf(guard(parse)),
		"parseKey":    js.FuncOf(guard(parseKey)),
		"verify":      js.FuncOf(guard(verify)),
		"generateKey": js.FuncOf(guard(generateKey)),
		"publicKey":   js.FuncOf(guard(publicKey)),
		"createLog":   js.FuncOf(guard(createLog)),
		"issue":       js.FuncOf(guard(issue)),
		"qr":          js.FuncOf(guard(qr)),
		"zip":         js.FuncOf(guard(zipFiles)),
	}
	js.Global().Set("__pqqr", js.ValueOf(api))
	if cb := js.Global().Get("__pqqrReady"); cb.Type() == js.TypeFunction {
		cb.Invoke()
	}
	select {}
}

// guard turns a panic, such as a JavaScript argument of the wrong type,
// into an {error} result.
func guard(f func([]js.Value) any) func(js.Value, []js.Value) any {
	return func(_ js.Value, args []js.Value) (out any) {
		defer func() {
			if r := recover(); r != nil {
				out = errObj(fmt.Errorf("pqqr: %v", r))
			}
		}()
		return f(args)
	}
}

func errObj(err error) any {
	return map[string]any{"error": err.Error(), "notVerified": errors.Is(err, pqqr.ErrNotVerified)}
}

func bytesOf(v js.Value) []byte {
	if v.Type() == js.TypeString {
		return []byte(v.String())
	}
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func toJS(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

// filesOf reads a {path: Uint8Array} object.
func filesOf(v js.Value) map[string][]byte {
	files := map[string][]byte{}
	keys := js.Global().Get("Object").Call("keys", v)
	for i := range keys.Length() {
		k := keys.Index(i).String()
		files[k] = bytesOf(v.Get(k))
	}
	return files
}

func filesToJS(files map[string][]byte) js.Value {
	o := js.Global().Get("Object").New()
	for k, b := range files {
		if b == nil {
			o.Set(k, js.Null())
		} else {
			o.Set(k, toJS(b))
		}
	}
	return o
}

// parse(text) returns {origin, index, start, end, path}.
func parse(args []js.Value) any {
	c, err := pqqr.ParseText(args[0].String())
	if err != nil {
		return errObj(err)
	}
	return map[string]any{
		"origin": c.Origin, "index": float64(c.Index), "start": float64(c.Start), "end": float64(c.End),
		"path": pqqr.SubtreePath(c.Start, c.End),
	}
}

// parseKey(vkey) returns {name}.
func parseKey(args []js.Value) any {
	v, err := pqqr.ParseVerifier(args[0].String())
	if err != nil {
		return errObj(err)
	}
	return map[string]any{"name": v.Name()}
}

// verify(text, vkey, witnesses (array of vkeys), quorum, subtreeNote)
// returns {payload, payloadBytes, payloadBase64, text: bool, origin, index}.
func verify(args []js.Value) any {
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
	if err := pqqr.VerifyCode(c, p, bytesOf(args[4])); err != nil {
		return errObj(err)
	}
	return map[string]any{
		"payload":       string(c.Payload),
		"payloadBytes":  toJS(c.Payload),
		"payloadBase64": base64.StdEncoding.EncodeToString(c.Payload),
		"text":          utf8.Valid(c.Payload),
		"origin":        c.Origin,
		"index":         float64(c.Index),
	}
}

// generateKey(name) returns {privateKey (PEM), vkey}.
func generateKey(args []js.Value) any {
	s, pem, err := pqqr.GenerateKey(args[0].String())
	if err != nil {
		return errObj(err)
	}
	return map[string]any{"privateKey": string(pem), "vkey": s.Verifier().String()}
}

// publicKey(privateKey) returns {name, vkey}.
func publicKey(args []js.Value) any {
	s, err := pqqr.ParseKey(bytesOf(args[0]))
	if err != nil {
		return errObj(err)
	}
	return map[string]any{"name": s.Name(), "vkey": s.Verifier().String()}
}

// createLog(privateKey) returns {files}: an empty log.
func createLog(args []js.Value) any {
	s, err := pqqr.ParseKey(bytesOf(args[0]))
	if err != nil {
		return errObj(err)
	}
	st := pqqr.NewMemStore(nil)
	if _, err := pqqr.CreateLogIn(st, s); err != nil {
		return errObj(err)
	}
	return map[string]any{"files": filesToJS(st.Files())}
}

// issue(privateKey, files, payloads (array of strings or Uint8Arrays),
// linkBase) returns {codes: [{text, link, index}], changes}: changes maps
// each file written to its new contents, and each removed to null. Every
// payload is checked to fit in a QR code before anything is signed.
func issue(args []js.Value) any {
	s, err := pqqr.ParseKey(bytesOf(args[0]))
	if err != nil {
		return errObj(err)
	}
	st := pqqr.NewMemStore(filesOf(args[1]))
	l := pqqr.OpenLogIn(st, s)
	cp, _, err := l.Checkpoint()
	if err != nil {
		return errObj(err)
	}
	link := ""
	if len(args) > 3 && args[3].Type() == js.TypeString {
		link = args[3].String()
	}
	payloads := make([][]byte, args[2].Length())
	for i := range payloads {
		payloads[i] = bytesOf(args[2].Index(i))
	}
	for i, p := range payloads {
		if err := pqqr.CheckFits(s.Name(), cp.Size+int64(len(payloads)), p, link); err != nil {
			return errObj(fmt.Errorf("payload %d: %w", i+1, err))
		}
	}
	codes, err := l.Issue(payloads)
	if err != nil {
		return errObj(err)
	}
	out := make([]any, len(codes))
	for i, c := range codes {
		o := map[string]any{"text": c.String(), "index": float64(c.Index)}
		if link != "" {
			o["link"] = c.URL(link)
		}
		out[i] = o
	}
	return map[string]any{"codes": out, "changes": filesToJS(st.Changes())}
}

// qr(text) returns {size, version, modules (Uint8Array, 1 dark, row by
// row), svg}, at error correction level M.
func qr(args []js.Value) any {
	q, err := pqqr.EncodeQR(args[0].String())
	if err != nil {
		return errObj(err)
	}
	m := make([]byte, q.Size*q.Size)
	for y := range q.Size {
		for x := range q.Size {
			if q.Dark(x, y) {
				m[y*q.Size+x] = 1
			}
		}
	}
	return map[string]any{"size": q.Size, "version": q.Version, "modules": toJS(m), "svg": string(q.SVG())}
}

// zip(files) returns a zip archive of a log's files, to unpack on a web
// server.
func zipFiles(args []js.Value) any {
	files := filesOf(args[0])
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range names {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return errObj(err)
		}
		f.Write(files[name])
	}
	if err := w.Close(); err != nil {
		return errObj(err)
	}
	return toJS(b.Bytes())
}
