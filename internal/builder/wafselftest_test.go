package builder

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestRuleIDsFromCorazaLog(t *testing.T) {
	log := `{"level":"error","msg":"[client \"127.0.0.1\"] Coraza: Warning. Method is not allowed by policy [file \"@owasp_crs/REQUEST-911-METHOD-ENFORCEMENT.conf\"] [line \"1\"] [id \"911100\"] [rev \"\"]"}
{"level":"error","msg":"Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded [id "949110"]"}
noise [id "911100"]`
	got := ruleIDs(log)
	if strings.Join(got, ",") != "911100,949110" {
		t.Errorf("IDs = %v", got)
	}
}

func TestSendProbes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			w.WriteHeader(403)
			return
		}
		if r.Host != "vault.example.com" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(ps)
	probes := []WAFProbe{
		{Site: "vault", Method: "GET", Host: "vault.example.com", Port: port},
		{Site: "vault", Method: "PUT", Host: "vault.example.com", Port: port},
	}
	fails := sendProbes(context.Background(), probes)
	if len(fails) != 1 || fails[0].Probe.Method != "PUT" || fails[0].Status != 403 {
		t.Fatalf("Fehler = %+v", fails)
	}
}
