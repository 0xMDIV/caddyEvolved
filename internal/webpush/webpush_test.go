package webpush

import (
	"crypto/ecdh"
	"testing"
)

// The example of RFC 8291, appendix A.
func TestEncryptRFC8291(t *testing.T) {
	var s Subscription
	s.Endpoint = "https://push.example.net/x"
	s.Keys.P256dh = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	s.Keys.Auth = "BTBZMqHH6r4Tts7J_aSIgg"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ := unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
	own, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	salt, _ := unb64("DGv6ra1nlYgDCS1FRnbzlw")
	got, err := encrypt(s, []byte("When I grow up, I want to be a watermelon"), own, salt)
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if b64(got) != want {
		t.Errorf("verschlüsselt anders als im RFC:\n%s", b64(got))
	}
	s.Endpoint = "http://127.0.0.1/x"
	if s.Validate() == nil {
		t.Error("http angenommen")
	}
}
