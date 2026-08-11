package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/c2sp/wycheproof/vectorgen"
	"github.com/geomys/ascon-wycheproof-gen/internal/ascon"
)

type vector struct {
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Key     string   `json:"key"`
	IV      string   `json:"iv"`
	AAD     string   `json:"aad"`
	Msg     string   `json:"msg"`
	CT      string   `json:"ct"`
	Tag     string   `json:"tag"`
	Result  string   `json:"result"`
}

type source struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type groupTemplate struct {
	IVSize  int    `json:"ivSize"`
	KeySize int    `json:"keySize"`
	TagSize int    `json:"tagSize"`
	Type    string `json:"type"`
	Source  source `json:"source"`
}

type note struct {
	BugType     string `json:"bugType"`
	Description string `json:"description"`
	Effect      string `json:"effect,omitempty"`
}

type builder struct {
	tests  []vector
	oracle string
}

func deterministic(label string, n int) []byte {
	out := make([]byte, 0, n)
	for counter := 0; len(out) < n; counter++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("ascon-sp800-232/%s/%d", label, counter)))
		out = append(out, h[:]...)
	}
	return out[:n]
}
func ramp(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}
func hx(b []byte) string { return hex.EncodeToString(b) }
func (b *builder) addValid(comment string, flags []string, key, nonce, aad, msg []byte) vector {
	a, err := ascon.New(key)
	if err != nil {
		panic(err)
	}
	sealed := a.Seal(nil, nonce, msg, aad)
	ct, tag := sealed[:len(msg)], sealed[len(msg):]
	if b.oracle != "" {
		cmd := exec.Command(b.oracle, hx(key), hx(nonce), hx(aad), hx(msg))
		got, err := cmd.Output()
		if err != nil {
			panic(fmt.Sprintf("C oracle: %v", err))
		}
		got = bytes.TrimSpace(got)
		if string(got) != hx(sealed) {
			panic(fmt.Sprintf("oracle mismatch for %s: go=%x c=%s", comment, sealed, got))
		}
	}
	v := vector{Comment: comment, Flags: flags, Key: hx(key), IV: hx(nonce), AAD: hx(aad), Msg: hx(msg), CT: hx(ct), Tag: hx(tag), Result: "valid"}
	b.tests = append(b.tests, v)
	return v
}
func (b *builder) addInvalid(base vector, comment, flag string, mutate func(*vector)) {
	v := base
	v.Comment = comment
	v.Flags = []string{flag}
	v.Result = "invalid"
	mutate(&v)
	b.tests = append(b.tests, v)
}
func flipHexBit(s string, bit int) string {
	p, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	p[bit/8] ^= 1 << uint(bit%8)
	return hx(p)
}

func modifiedTags(tag string) []struct {
	comment string
	tag     string
} {
	bits := []int{0, 1, 7, 8, 31, 32, 33, 63, 64, 71, 77, 80, 96, 97, 103, 120, 121, 126, 127}
	var out []struct{ comment, tag string }
	for _, bit := range bits {
		out = append(out, struct{ comment, tag string }{fmt.Sprintf("tag bit %d flipped", bit), flipHexBit(tag, bit)})
	}
	for _, pair := range [][2]int{{0, 64}, {31, 63}, {63, 127}} {
		x := flipHexBit(flipHexBit(tag, pair[0]), pair[1])
		out = append(out, struct{ comment, tag string }{fmt.Sprintf("tag bits %d and %d flipped", pair[0], pair[1]), x})
	}
	p, _ := hex.DecodeString(tag)
	variants := []struct {
		name string
		fn   func(byte) byte
	}{{"all tag bits flipped", func(x byte) byte { return ^x }}, {"tag changed to all zero", func(byte) byte { return 0 }}, {"tag changed to all one", func(byte) byte { return 0xff }}, {"tag MSBs flipped", func(x byte) byte { return x ^ 0x80 }}, {"tag LSBs flipped", func(x byte) byte { return x ^ 1 }}}
	for _, variant := range variants {
		q := append([]byte(nil), p...)
		for i := range q {
			q[i] = variant.fn(q[i])
		}
		out = append(out, struct{ comment, tag string }{variant.name, hx(q)})
	}
	return out
}

func baseline(oracle string) *builder {
	b := &builder{oracle: oracle}
	b.addValid("NIST/ascon-c known-answer test, empty AAD and plaintext", []string{"Ktv"}, ramp(0, 16), ramp(16, 16), nil, nil)
	for _, spec := range []struct{ ads, msgs []int }{
		{[]int{0}, seq(0, 33)}, {seq(0, 33), []int{16}}, {[]int{0}, []int{224, 255, 256, 257}}, {[]int{224, 255, 256, 257}, []int{20}}, {[]int{63, 64, 65}, []int{63, 64, 65}},
	} {
		for _, al := range spec.ads {
			for _, ml := range spec.msgs {
				label := fmt.Sprintf("baseline-aad-%d-msg-%d-%d", al, ml, len(b.tests))
				b.addValid(fmt.Sprintf("pseudorandom aad=%d msg=%d", al, ml), []string{"Pseudorandom"}, deterministic(label+"-key", 16), deterministic(label+"-nonce", 16), deterministic(label+"-aad", al), deterministic(label+"-msg", ml))
			}
		}
	}
	key, nonce := ramp(0, 16), ramp(80, 16)
	for _, ml := range []int{0, 15, 16, 17} {
		base := b.addValid(fmt.Sprintf("tag-check base msg=%d", ml), []string{"Pseudorandom"}, key, nonce, nil, ramp(0, ml))
		for _, mutation := range modifiedTags(base.Tag) {
			mutation := mutation
			b.addInvalid(base, mutation.comment, "ModifiedTag", func(v *vector) { v.Tag = mutation.tag })
		}
	}
	return b
}
func seq(lo, hi int) []int {
	r := make([]int, hi-lo+1)
	for i := range r {
		r[i] = lo + i
	}
	return r
}
func addTargeted(b *builder) {
	key, nonce := ramp(0, 16), ramp(16, 16)
	pairs := [][2]int{{0, 0}, {0, 1}, {1, 0}, {1, 1}, {7, 9}, {8, 8}, {9, 7}, {15, 15}, {16, 16}, {17, 17}, {16, 0}, {0, 16}, {16, 1}, {1, 16}, {31, 32}, {32, 31}, {33, 17}, {17, 33}, {257, 513}}
	var bases []vector
	for _, p := range pairs {
		al, ml := p[0], p[1]
		bases = append(bases, b.addValid(fmt.Sprintf("rate-boundary ramp aad=%d msg=%d", al, ml), []string{"RateBoundary"}, key, nonce, ramp(0x30, al), ramp(0x80, ml)))
	}
	patterns := [][]byte{make([]byte, 33), bytes.Repeat([]byte{0xff}, 33), deterministic("bit-pattern", 33)}
	for i, p := range patterns {
		b.addValid(fmt.Sprintf("byte-pattern %d", i), []string{"BytePattern"}, key, nonce, p, p)
	}
	for pos := 0; pos < 16; pos++ {
		k := make([]byte, 16)
		n := make([]byte, 16)
		k[pos] = 1
		n[15-pos] = 0x80
		b.addValid(fmt.Sprintf("key/nonce byte positions %d/%d", pos, 15-pos), []string{"ByteOrder"}, k, n, ramp(1, 17), ramp(0x41, 17))
	}
	base := bases[len(bases)-2] // aad=17,msg=33: partial final block and multiple blocks
	for _, bit := range []int{0, 7, 8, 63, 64, 127} {
		b.addInvalid(base, fmt.Sprintf("targeted tag bit %d flipped", bit), "ModifiedTag", func(v *vector) { v.Tag = flipHexBit(v.Tag, bit) })
	}
	for _, bit := range []int{0, 63, 64, 127, 128, 255, 263} {
		b.addInvalid(base, fmt.Sprintf("ciphertext bit %d flipped", bit), "ModifiedCiphertext", func(v *vector) { v.CT = flipHexBit(v.CT, bit) })
	}
	for _, kind := range []string{"key", "nonce", "aad"} {
		b.addInvalid(base, kind+" bit 0 flipped", "ModifiedInput", func(v *vector) {
			switch kind {
			case "key":
				v.Key = flipHexBit(v.Key, 0)
			case "nonce":
				v.IV = flipHexBit(v.IV, 0)
			case "aad":
				v.AAD = flipHexBit(v.AAD, 0)
			}
		})
	}
}
func rawJSON(v any) jsontext.Value {
	out, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return out
}

func notes() vectorgen.RawObject {
	entries := []struct {
		name string
		note note
	}{
		{"ByteOrder", note{BugType: "FUNCTIONALITY", Description: "Nonzero bytes at distinct key and nonce positions detect incorrect byte ordering."}},
		{"BytePattern", note{BugType: "FUNCTIONALITY", Description: "Structured byte patterns exercise byte ordering and state insertion."}},
		{"Ktv", note{BugType: "BASIC", Description: "Known-answer test from the ascon-c reference implementation."}},
		{"ModifiedCiphertext", note{BugType: "AUTH_BYPASS", Description: "Exactly one ciphertext bit was changed.", Effect: "Accepting this vector bypasses authentication."}},
		{"ModifiedInput", note{BugType: "AUTH_BYPASS", Description: "Exactly one key, nonce, or associated-data bit was changed.", Effect: "Accepting this vector bypasses authentication."}},
		{"ModifiedTag", note{BugType: "AUTH_BYPASS", Description: "Exactly one authentication-tag bit was changed.", Effect: "Accepting this vector bypasses authentication."}},
		{"Pseudorandom", note{BugType: "FUNCTIONALITY", Description: "Deterministic pseudorandom inputs covering a range of lengths."}},
		{"RateBoundary", note{BugType: "FUNCTIONALITY", Description: "Lengths around the 8-byte word and 16-byte rate boundaries."}},
	}
	out := make(vectorgen.RawObject, 0, len(entries))
	for _, entry := range entries {
		out = append(out, vectorgen.ObjectMember[jsontext.Value]{Name: entry.name, Value: rawJSON(entry.note)})
	}
	return out
}

func write(path string, b *builder) {
	tests := make([]jsontext.Value, len(b.tests))
	for i, test := range b.tests {
		tests[i] = rawJSON(test)
	}
	env := vectorgen.AddEnvelope{
		Algorithm: "ASCON-AEAD128",
		Schema:    "aead_test_schema_v1.json",
		Header: []string{
			"Test vectors for Ascon-AEAD128 standardized in NIST SP 800-232.",
			"These vectors are not compatible with the pre-standardization Ascon-128a v1.2 algorithm.",
		},
		Notes: notes(),
		GroupTemplate: rawJSON(groupTemplate{
			IVSize: 128, KeySize: 128, TagSize: 128, Type: "AeadTest",
			Source: source{Name: "cpu/ascon-wycheproof-gen", Version: "0.0.1"},
		}),
		Tests: tests,
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		panic(err)
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".genvectors-*.json")
	if err != nil {
		panic(err)
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		panic(err)
	}
	if err := os.Remove(tmp); err != nil {
		panic(err)
	}
	defer os.Remove(tmp)
	defer os.Remove(tmp + ".rej")
	if err := vectorgen.Add(tmp, env, vectorgen.Options{}); err != nil {
		panic(err)
	}
	if err := os.Chmod(tmp, 0644); err != nil {
		panic(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		panic(err)
	}
}
func main() {
	oracle := "bin/ascon-ref"
	if _, err := os.Stat(oracle); err != nil {
		oracle = ""
	}
	base := baseline(oracle)
	write("testvectors/baseline.json", base)
	addTargeted(base)
	write("testvectors/ascon_sp800_232_aead128_test.json", base)
	fmt.Printf("baseline=%d final=%d\n", len(baseline("").tests), len(base.tests))
}
