//go:build ignore

// Generates tests/golden/der_decode.tsv and der_encode.tsv from Go's
// encoding/asn1. Run: go run tests/golden/gen_der.go tests/golden
package main

import (
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func h(b []byte) string { return hex.EncodeToString(b) }

// bigText: optional "-" then the hex of the magnitude ("00" for zero).
func bigText(v *big.Int) string {
	s := ""
	if v.Sign() < 0 {
		s = "-"
	}
	m := new(big.Int).Abs(v).Bytes()
	if len(m) == 0 {
		m = []byte{0}
	}
	return s + h(m)
}

func mustMarshal(v interface{}, params string) []byte {
	b, err := asn1.MarshalWithParams(v, params)
	if err != nil {
		panic(err)
	}
	return b
}

// decodeKind returns "ERR" or the canonical value text for one kind.
func decodeKind(kind string, in []byte) string {
	var rest []byte
	var err error
	switch kind {
	case "int":
		var v int64
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return fmt.Sprint(v)
	case "bigint":
		var v *big.Int
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return bigText(v)
	case "bool":
		var v bool
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return fmt.Sprint(v)
	case "oid":
		var v asn1.ObjectIdentifier
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return v.String()
	case "bits":
		var v asn1.BitString
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return fmt.Sprintf("%d:%s", v.BitLength, h(v.Bytes))
	case "octets":
		var v []byte
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return h(v)
	case "utf8":
		var v string
		rest, err = asn1.UnmarshalWithParams(in, &v, "utf8")
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return h([]byte(v))
	case "printable":
		var v string
		rest, err = asn1.UnmarshalWithParams(in, &v, "printable")
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return h([]byte(v))
	case "ia5":
		var v string
		rest, err = asn1.UnmarshalWithParams(in, &v, "ia5")
		if err != nil || len(rest) > 0 {
			return "ERR"
		}
		return h([]byte(v))
	case "utctime":
		var v time.Time
		rest, err = asn1.Unmarshal(in, &v)
		if err != nil || len(rest) > 0 || in[0] != 0x17 {
			return "ERR"
		}
		return fmt.Sprint(v.Unix())
	case "gentime":
		var v time.Time
		rest, err = asn1.UnmarshalWithParams(in, &v, "generalized")
		if err != nil || len(rest) > 0 || in[0] != 0x18 {
			return "ERR"
		}
		return fmt.Sprint(v.Unix())
	}
	panic(kind)
}

func main() {
	dir := os.Args[1]
	r := rand.New(rand.NewSource(7))
	type seedCase struct {
		kind string
		der  []byte
	}
	var seeds []seedCase
	for _, v := range []int64{0, 1, 127, 128, 255, 256, -1, -128, -129, 65535, 1 << 40, -(1 << 40), 9223372036854775807, -9223372036854775808} {
		seeds = append(seeds, seedCase{"int", mustMarshal(v, "")})
	}
	for _, s := range []string{"123456789012345678901234567890", "-98765432109876543210", "255", "256", "0"} {
		b, _ := new(big.Int).SetString(s, 10)
		seeds = append(seeds, seedCase{"bigint", mustMarshal(b, "")})
	}
	seeds = append(seeds, seedCase{"bool", mustMarshal(true, "")}, seedCase{"bool", mustMarshal(false, "")})
	for _, o := range []asn1.ObjectIdentifier{{1, 2, 840, 113549, 1, 1, 11}, {2, 5, 4, 3}, {1, 3, 101, 112}, {2, 999, 3}, {0, 9, 2342, 19200300, 100, 1, 25}, {2, 5, 29, 17}} {
		seeds = append(seeds, seedCase{"oid", mustMarshal(o, "")})
	}
	seeds = append(seeds, seedCase{"bits", mustMarshal(asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3}, "")},
		seedCase{"bits", mustMarshal(asn1.BitString{Bytes: []byte{0xff, 0x80}, BitLength: 9}, "")},
		seedCase{"bits", mustMarshal(asn1.BitString{Bytes: []byte{}, BitLength: 0}, "")},
		seedCase{"octets", mustMarshal([]byte{1, 2, 3}, "")}, seedCase{"octets", mustMarshal([]byte{}, "")},
		seedCase{"utf8", mustMarshal("héllo €", "utf8")}, seedCase{"utf8", mustMarshal("", "utf8")},
		seedCase{"printable", mustMarshal("Hello, World (1)", "printable")},
		seedCase{"ia5", mustMarshal("user@example.com", "ia5")})
	for _, t := range []time.Time{time.Unix(0, 0), time.Unix(1672531200, 0), time.Unix(946684799, 0), time.Unix(2524607999, 0), time.Unix(-631152000, 0)} {
		seeds = append(seeds, seedCase{"utctime", mustMarshal(t.UTC(), "utc")})
	}
	for _, t := range []time.Time{time.Unix(0, 0), time.Unix(1672531200, 0), time.Unix(2524608000, 0), time.Unix(253402300799, 0), time.Unix(951782400, 0)} {
		seeds = append(seeds, seedCase{"gentime", mustMarshal(t.UTC(), "generalized")})
	}
	alphabet := []byte{0x00, 0x01, 0x7f, 0x80, 0x81, 0xff, 0x30, 0x2d, 0x5a, 0x20, 0x2a, 0x40}
	var sb strings.Builder
	emit := func(kind string, in []byte) {
		sb.WriteString(kind + "\t" + h(in) + "\t" + decodeKind(kind, in) + "\n")
	}
	for _, s := range seeds {
		emit(s.kind, s.der)
		for i := 0; i < 60; i++ {
			b := append([]byte{}, s.der...)
			for m := 0; m < 1+r.Intn(2); m++ {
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
					b[p] ^= 1 << uint(r.Intn(8))
				}
			}
			emit(s.kind, b)
		}
	}
	os.WriteFile(filepath.Join(dir, "der_decode.tsv"), []byte(sb.String()), 0o644)

	// Encoding goldens: Go's Marshal output for values both sides can build.
	var eb strings.Builder
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 32767, 32768, -1, -127, -128, -129, -256, -32768, -32769, 1 << 31, 1<<62 + 5, 9223372036854775807, -9223372036854775808} {
		eb.WriteString("int\t" + fmt.Sprint(v) + "\t" + h(mustMarshal(v, "")) + "\n")
	}
	for _, o := range []asn1.ObjectIdentifier{{1, 2, 840, 113549, 1, 1, 11}, {2, 5, 4, 3}, {1, 3, 101, 112}, {2, 999, 3}, {0, 0}, {1, 39}, {2, 16, 840, 1, 101, 3, 4, 2, 1}, {1, 3, 6, 1, 4, 1, 311, 20, 2, 3}} {
		eb.WriteString("oid\t" + o.String() + "\t" + h(mustMarshal(o, "")) + "\n")
	}
	for _, ts := range []int64{0, 1, 86399, 946684799, 951782400, 1672531200, 1709210096, 2524607999, -631152000} {
		eb.WriteString("utc\t" + fmt.Sprint(ts) + "\t" + h(mustMarshal(time.Unix(ts, 0).UTC(), "utc")) + "\n")
	}
	for _, ts := range []int64{0, 1672531200, 2524608000, 4102444800, 253402300799, -62135596800, -1} {
		eb.WriteString("gen\t" + fmt.Sprint(ts) + "\t" + h(mustMarshal(time.Unix(ts, 0).UTC(), "generalized")) + "\n")
	}
	for _, s := range []string{"", "a", "héllo € \U0001F600"} {
		eb.WriteString("utf8\t" + h([]byte(s)) + "\t" + h(mustMarshal(s, "utf8")) + "\n")
	}
	for _, s := range []string{"", "Hello, World (1)"} {
		eb.WriteString("printable\t" + h([]byte(s)) + "\t" + h(mustMarshal(s, "printable")) + "\n")
	}
	eb.WriteString("ia5\t" + h([]byte("user@example.com")) + "\t" + h(mustMarshal("user@example.com", "ia5")) + "\n")
	for _, b := range []asn1.BitString{{Bytes: []byte{0xa0}, BitLength: 3}, {Bytes: []byte{0xff, 0x80}, BitLength: 9}, {Bytes: []byte{}, BitLength: 0}, {Bytes: []byte{0x01}, BitLength: 8}} {
		eb.WriteString("bits\t" + fmt.Sprintf("%d:%s", b.BitLength, h(b.Bytes)) + "\t" + h(mustMarshal(b, "")) + "\n")
	}
	for _, s := range []string{"0", "255", "256", "123456789012345678901234567890", "-98765432109876543210", "-1", "-256"} {
		b, _ := new(big.Int).SetString(s, 10)
		eb.WriteString("bigint\t" + bigText(b) + "\t" + h(mustMarshal(b, "")) + "\n")
	}
	// SET OF ordering
	set := mustMarshal([]int{300, 5, 70000, 1}, "set")
	eb.WriteString("setint\t300,5,70000,1\t" + h(set) + "\n")
	os.WriteFile(filepath.Join(dir, "der_encode.tsv"), []byte(eb.String()), 0o644)
}
