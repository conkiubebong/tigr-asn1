//go:build ignore

// Generates tests/golden/pem_decode.tsv and pem_encode.tsv from Go's
// encoding/pem. Run: go run tests/golden/gen_pem.go tests/golden
package main

import (
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func summarize(in []byte) string {
	var sb strings.Builder
	rest := in
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			break
		}
		keys := make([]string, 0, len(b.Headers))
		for k := range b.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		hs := make([]string, 0)
		for _, k := range keys {
			hs = append(hs, hex.EncodeToString([]byte(k))+"="+hex.EncodeToString([]byte(b.Headers[k])))
		}
		sb.WriteString("B:" + hex.EncodeToString([]byte(b.Type)) + "|" + strings.Join(hs, "&") + "|" + hex.EncodeToString(b.Bytes) + ";")
		rest = r
	}
	sb.WriteString(fmt.Sprintf("R:%d", len(rest)))
	return sb.String()
}

func main() {
	dir := os.Args[1]
	cert := "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw\nDgYDVQQKEwdBY21lIENvMB4XDTE3MTAyMDE5NDMwNloXDTE4MTAyMDE5NDMwNlow\n-----END CERTIFICATE-----\n"
	key := "-----BEGIN TEST DATA-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123\n\nAAECAwQFBgcICQoLDA0ODw==\n-----END TEST DATA-----\n"
	empty := "-----BEGIN EMPTY-----\n-----END EMPTY-----\n"
	cases := []string{
		cert, key, empty, cert + key + empty,
		"junk before\n" + cert + "junk between\n" + key + "trailing",
		strings.ReplaceAll(cert, "\n", "\r\n"),
		strings.ReplaceAll(key, "\n", "\r\n"),
		strings.ReplaceAll(cert, "\n", " \t\n"),
		strings.ReplaceAll(cert, "-----END CERTIFICATE-----", "-----END CERTIFICATE-----   "),
		strings.ReplaceAll(cert, "-----END CERTIFICATE-----", "-----END CERTIFICATE----- x"),
		strings.ReplaceAll(cert, "END CERTIFICATE", "END CERTIFICAT"),
		strings.ReplaceAll(cert, "END CERTIFICATE", "END OTHER"),
		strings.TrimSuffix(cert, "-----END CERTIFICATE-----\n"),
		"-----BEGIN A-----\n-----BEGIN B-----\nAAEC\n-----END B-----\n",
		"-----BEGIN A-----\nAAEC\n-----END A-----\n-----END A-----\n",
		"-----END A-----\n-----BEGIN A-----\nAAEC\n-----END A-----",
		"-----BEGIN A-----\nAAE=\n-----END A-----\n", "-----BEGIN A-----\nAAE\n-----END A-----\n",
		"-----BEGIN A-----\nAA==\n-----END A-----\n", "-----BEGIN A-----\nAA=\n-----END A-----\n",
		"-----BEGIN A-----\nA\nA\nE=\n-----END A-----\n", "-----BEGIN A-----\nAA E =\n-----END A-----\n",
		"-----BEGIN A-----\nAAE=AAE=\n-----END A-----\n", "-----BEGIN A-----\nAAE=\nAAE=\n-----END A-----\n",
		"-----BEGIN A-----\n!!!!\n-----END A-----\n", "-----BEGIN A-----\nAAEC\n\n-----END A-----\n",
		"-----BEGIN A-----\nK: v\nAAEC\n-----END A-----\n", "-----BEGIN A-----\nK: v\n\nAAEC\n-----END A-----\n",
		"-----BEGIN A-----\nK: v\n-----END A-----\n", "-----BEGIN A-----\nK: v\nK: w\n\nAAEC\n-----END A-----\n",
		"-----BEGIN A-----\n  K :  v  \n\nAAEC\n-----END A-----\n", "-----BEGIN A-----\n: v\n\nAAEC\n-----END A-----\n",
		"-----BEGIN A", "-----BEGIN A-----", "-----BEGIN A-----\n", "-----BEGIN -----\nAAEC\n-----END -----\n",
		"-----BEGIN A B-----\nAAEC\n-----END A B-----\n", "-----BEGIN A-----\nAAEC\n-----END A-----", "\n-----BEGIN A-----\nAAEC\n-----END A-----\n",
		"x-----BEGIN A-----\nAAEC\n-----END A-----\n", "-----BEGIN A-----x\nAAEC\n-----END A-----\n", " -----BEGIN A-----\nAAEC\n-----END A-----\n",
		"", "\n", "-----", "-----END A-----\n",
		"-----BEGIN A-----\r\nAAEC\r\n-----END A-----\r\n", "-----BEGIN A-----\nAAEC\n-----END A-----\r\n",
		"-----BEGIN A-----\nAAEC-----END A-----\n", "-----BEGIN A-----\n-----END A-----", "-----BEGIN A-----\n-----END A-----\n-----BEGIN B-----\nAA==\n-----END B-----\n",
	}
	r := rand.New(rand.NewSource(42))
	alphabet := []byte("-\n :=AB+/\r\t\x00\xff")
	bases := []string{cert, key, empty, cert + key}
	for i := 0; i < 1200; i++ {
		b := []byte(bases[r.Intn(len(bases))])
		for m := 0; m < 1+r.Intn(3); m++ {
			if len(b) == 0 {
				break
			}
			p := r.Intn(len(b))
			switch r.Intn(4) {
			case 0:
				b[p] = alphabet[r.Intn(len(alphabet))]
			case 1:
				b = append(b[:p], b[p+1:]...)
			case 2:
				b = append(b[:p], append([]byte{alphabet[r.Intn(len(alphabet))]}, b[p:]...)...)
			case 3:
				q := p + r.Intn(10)
				if q > len(b) {
					q = len(b)
				}
				b = append(b[:p], b[q:]...)
			}
		}
		cases = append(cases, string(b))
	}
	var sb strings.Builder
	for _, c := range cases {
		sb.WriteString(hex.EncodeToString([]byte(c)) + "\t" + summarize([]byte(c)) + "\n")
	}
	os.WriteFile(filepath.Join(dir, "pem_decode.tsv"), []byte(sb.String()), 0o644)

	type enc struct {
		typ  string
		hd   map[string]string
		data []byte
	}
	encs := []enc{
		{"CERTIFICATE", nil, []byte{}}, {"CERTIFICATE", nil, []byte{1}}, {"CERTIFICATE", nil, []byte{1, 2}}, {"CERTIFICATE", nil, []byte{1, 2, 3}},
		{"X", map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES,00", "Alpha": "1"}, []byte("hello world")},
		{"X", map[string]string{"Zed": "z", "Beta": "b"}, []byte{}},
	}
	long := make([]byte, 100)
	for i := range long {
		long[i] = byte(i * 7)
	}
	encs = append(encs, enc{"BIG", nil, long})
	for n := 45; n <= 50; n++ {
		encs = append(encs, enc{"EDGE", nil, long[:n]})
	}
	var eb strings.Builder
	for _, e := range encs {
		hs := []string{}
		keys := []string{}
		for k := range e.hd {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			hs = append(hs, k+"="+e.hd[k])
		}
		out := pem.EncodeToMemory(&pem.Block{Type: e.typ, Headers: e.hd, Bytes: e.data})
		eb.WriteString(e.typ + "\t" + strings.Join(hs, "&") + "\t" + hex.EncodeToString(e.data) + "\t" + hex.EncodeToString(out) + "\n")
	}
	os.WriteFile(filepath.Join(dir, "pem_encode.tsv"), []byte(eb.String()), 0o644)
}
