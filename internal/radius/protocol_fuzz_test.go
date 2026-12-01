package radius

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"

	layehradius "layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// Seed inputs are synthetic protocol regression vectors, not claims of vendor
// certification. Go runs these seeds in ordinary tests and retains minimized
// failures under testdata/fuzz when a mutation campaign finds a defect.
func FuzzVendorAttributeDecode(f *testing.F) {
	for _, seed := range [][]byte{
		{}, {0}, {0, 0, 0, 9}, {0, 0, 0, 9, 1, 0}, {0, 0, 0, 9, 1, 1},
		{0, 0, 0, 9, 1, 2}, {0, 0, 0, 9, 1, 255},
		{0, 0, 0, 9, 1, 3, 'x', 1, 3, 'y'},
		{0, 0, 0, 9, 2, 3, 31}, {0, 0, 0, 9, 2, 3, 32},
		{0, 0, 0, 9, 3, 6, 4, 4, 5, 2},
	} {
		f.Add(seed, uint8(1), uint8(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, typeWidth, lengthWidth uint8) {
		if len(raw) > radiusMaxPacketBytes {
			t.Skip()
		}
		before := bytes.Clone(raw)
		format := VendorAttributeFormat{TypeOctets: []int{1, 2, 4}[int(typeWidth)%3], LengthOctets: int(lengthWidth) % 3}
		packet := layehradius.New(layehradius.CodeAccessRequest, []byte("fuzz-fixture"))
		packet.Add(rfc2865.VendorSpecific_Type, raw)
		specs := []VendorAttributeSpec{
			{VendorID: 9, Type: 2, HasTag: true, Format: format},
			{VendorID: 9, Type: 3, WireType: "tlv", Format: format},
			{VendorID: 9, Type: 4, OIDPath: []uint32{3, 4}, WireType: "tlv", Format: format},
			{VendorID: 9, Type: 5, OIDPath: []uint32{3, 4, 5}, WireType: "tlv", Format: format},
		}
		out, _ := DecodeVendorAttributes(packet, VSADecodeOptions{Format: format, Specs: specs})
		if !bytes.Equal(raw, before) {
			t.Fatal("decoder modified wire evidence")
		}
		if len(out) > len(raw)*5 {
			t.Fatal("unbounded grouped expansion")
		}
		for _, value := range out {
			if len(value.Raw) < value.Format.headerLen() || len(value.Raw) > len(raw) {
				t.Fatal("invalid decoded bounds")
			}
			if value.HasTag && value.Tag > 31 {
				t.Fatal("accepted invalid tag")
			}
			if len(value.OIDPath) > 5 {
				t.Fatal("group depth exceeded")
			}
		}
		// Returned raw evidence must not alias the caller's receive buffer.
		copyOut := make([][]byte, len(out))
		for i := range out {
			copyOut[i] = bytes.Clone(out[i].Raw)
		}
		for i := range raw {
			raw[i] ^= 0xff
		}
		for i := range out {
			if !bytes.Equal(out[i].Raw, copyOut[i]) {
				t.Fatal("decoded evidence aliases receive buffer")
			}
		}
	})
}

func FuzzVendorAttributeRoundTrip(f *testing.F) {
	for _, width := range []uint8{0, 1, 2} {
		for _, length := range []uint8{0, 1, 2} {
			f.Add([]byte("payload"), uint32(300), width, length, false, uint8(0))
			f.Add([]byte{}, uint32(1), width, length, true, uint8(31))
		}
	}
	f.Fuzz(func(t *testing.T, value []byte, typ uint32, width, length uint8, tagged bool, tag uint8) {
		if len(value) > 260 {
			t.Skip()
		}
		format := VendorAttributeFormat{TypeOctets: []int{1, 2, 4}[int(width)%3], LengthOctets: int(length) % 3}
		typ &= maxTypeForOctets(format.TypeOctets)
		if typ == 0 {
			typ = 1
		}
		spec := VendorAttributeSpec{VendorID: 424242, Type: typ, WireType: "octets", HasTag: tagged, Format: format}
		wireValue := bytes.Clone(value)
		if tagged {
			wireValue = append([]byte{tag}, wireValue...)
		}
		encoded, err := EncodeVendorAttribute(spec, wireValue)
		invalid := len(wireValue)+format.headerLen() > maxVendorPayloadLen || (tagged && tag > 31)
		if invalid {
			if err == nil {
				t.Fatal("encoder accepted oversized value or invalid tag")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		vsa, err := layehradius.NewVendorSpecific(spec.VendorID, encoded)
		if err != nil {
			t.Fatal(err)
		}
		packet := layehradius.New(layehradius.CodeAccessAccept, []byte("fuzz-fixture"))
		// Separate outer VSAs retain order and multiplicity for all formats,
		// including formats without an inner length field.
		packet.Add(rfc2865.VendorSpecific_Type, vsa)
		packet.Add(rfc2865.VendorSpecific_Type, vsa)
		decoded, errs := DecodeVendorAttributes(packet, VSADecodeOptions{Specs: []VendorAttributeSpec{spec}})
		if len(errs) != 0 || len(decoded) != 2 {
			t.Fatalf("round trip: %v, count %d", errs, len(decoded))
		}
		for i, item := range decoded {
			if item.VendorID != spec.VendorID || item.Type != typ || item.OuterIndex != i || !bytes.Equal(item.Value, value) || (tagged && item.Tag != tag) {
				t.Fatal("round trip changed identity, order, tag or content")
			}
		}
	})
}

func FuzzGroupedVendorDepth(f *testing.F) {
	f.Add([]byte{1, 2}, uint8(0))
	f.Add([]byte{1, 2}, uint8(7))
	f.Add([]byte{1, 255}, uint8(4))
	f.Fuzz(func(t *testing.T, leaf []byte, requestedDepth uint8) {
		if len(leaf) > 100 {
			t.Skip()
		}
		depth := int(requestedDepth % 12)
		payload := bytes.Clone(leaf)
		for i := 0; i < depth; i++ {
			payload = append([]byte{1, byte(len(payload) + 2)}, payload...)
		}
		var specs []VendorAttributeSpec
		for i := 1; i <= depth+1; i++ {
			path := make([]uint32, i)
			for j := range path {
				path[j] = 1
			}
			specs = append(specs, VendorAttributeSpec{VendorID: 9, Type: 1, OIDPath: path, WireType: "tlv", Format: DefaultVendorAttributeFormat()})
		}
		out, errs := decodeVendorPayload(9, payload, DefaultVendorAttributeFormat(), specs, 0, false, nil, 0)
		// Reusing type 1 in nested containers must advance the OID at each
		// level; matching an ancestor spec would silently reset provenance.
		for i := 0; i < depth && i < 5; i++ {
			if len(out) <= i || len(out[i].OIDPath) != i+1 {
				t.Fatal("nested repeated type lost its OID ancestry")
			}
		}
		for _, item := range out {
			if len(item.OIDPath) > 5 {
				t.Fatal("decoder exceeded depth limit")
			}
		}
		if depth > 5 && len(errs) == 0 {
			t.Fatal("over-depth group accepted without diagnostic")
		}
	})
}

func FuzzRadiusPacketValidation(f *testing.F) {
	for _, raw := range [][]byte{{}, {1}, make([]byte, 20), {1, 0, 0, 21}} {
		f.Add(raw)
	}
	valid := make([]byte, radiusHeaderBytes)
	valid[0] = byte(layehradius.CodeAccessRequest)
	binary.BigEndian.PutUint16(valid[2:4], uint16(len(valid)))
	f.Add(valid)
	f.Add(append(bytes.Clone(valid), 1, 0))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			t.Skip()
		}
		cfg := hardeningTestConfig()
		cfg.Radius.PacketHardening.RateLimitEnabled = false
		cfg.Radius.PacketHardening.ReplayCacheEnabled = false
		hardener := NewPacketHardener(cfg)
		before := bytes.Clone(raw)
		ctx := hardeningContextAt("192.0.2.10", time.Unix(1700000000, 0))
		result := hardener.ValidateRawPacket(ctx, raw)
		if !bytes.Equal(raw, before) {
			t.Fatal("validator modified packet")
		}
		if !result.Accepted {
			return
		}
		if len(raw) < radiusHeaderBytes || len(raw) > radiusMaxPacketBytes || int(binary.BigEndian.Uint16(raw[2:4])) != len(raw) {
			t.Fatal("accepted invalid packet length")
		}
		if result.Packet == nil || result.AttributeCount > cfg.Radius.PacketHardening.MaxAttributesPerPacket {
			t.Fatal("accepted invalid packet shape")
		}
		// Independently walk attribute lengths to catch parser disagreement.
		for offset := radiusHeaderBytes; offset < len(raw); {
			if offset+2 > len(raw) {
				t.Fatal("accepted truncated attribute header")
			}
			n := int(raw[offset+1])
			if n < 2 || offset+n > len(raw) {
				t.Fatal("accepted malformed attribute length")
			}
			offset += n
		}
	})
}

func FuzzCiscoAVPair(f *testing.F) {
	for _, value := range []string{"", "ip:inacl#1=permit ip any any", "shell:priv-lvl=15", "x=y", "x#0=y", "x#4097=y", "x=\x00y", "x=\ny", "ip:route=192.0.2.0/24 192.0.2.1", "x=" + strings.Repeat("a", 240), "ip:=x", "#1=y", "ip:#1=x"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			t.Skip()
		}
		pair, err := ParseCiscoAVPair(raw)
		if err != nil {
			return
		}
		if pair.Name == "" || pair.Value == "" || len(pair.Raw) > CiscoAVPairMaxValueLength {
			t.Fatal("accepted invalid AVPair")
		}
		for _, r := range pair.Raw {
			if unicode.IsControl(r) {
				t.Fatal("accepted control character")
			}
		}
		again, err := ParseCiscoAVPair(pair.Raw)
		if err != nil || !reflect.DeepEqual(again, pair) {
			t.Fatal("AVPair normalization is not stable")
		}
	})
}
