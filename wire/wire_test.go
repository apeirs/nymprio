package wire

import (
	"bytes"
	"testing"
)

func TestDecode(t *testing.T) {
	r := &Request{V: Version, Task: "t", Type: Upload, Req: "abc"}
	got, err := DecodeRequest(Encode(r))
	if err != nil || got.Req != "abc" {
		t.Fatal(err)
	}
	for _, bad := range []*Request{{V: 2, Type: Upload, Req: "a"}, {V: Version, Req: "a"}, {V: Version, Type: Upload},
		{V: Version, Type: Upload, Req: string(bytes.Repeat([]byte("a"), 65))}} {
		if _, err := DecodeRequest(Encode(bad)); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if _, err := DecodeRequest(append([]byte(`{"v":1,"type":"upload","req":"a","body":"`), bytes.Repeat([]byte("A"), MaxRequest)...)); err == nil {
		t.Error("oversized request accepted")
	}
	if _, err := DecodeRequest([]byte("not json")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := DecodeResponse(Encode(Fail("", CodeBusy, "x"))); err == nil {
		t.Error("response without request id accepted")
	}
	resp, err := DecodeResponse(Encode(Fail("q", CodeBusy, "x")))
	if err != nil || resp.OK || resp.Code != CodeBusy {
		t.Fatal(err)
	}
}
