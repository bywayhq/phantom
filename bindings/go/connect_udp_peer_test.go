package phantom

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type connectUDPPeerReady struct {
	Port    uint16 `json:"port"`
	RootDER []byte `json:"root_der"`
	Leg     string `json:"leg"`
	Aioquic string `json:"aioquic"`
	H2      string `json:"h2"`
	Hpack   string `json:"hpack"`
}

func startConnectUDPPeer(t *testing.T, command *exec.Cmd, directory string) connectUDPPeerReady {
	t.Helper()
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	settled := false
	t.Cleanup(func() {
		if settled {
			return
		}
		if err := os.WriteFile(filepath.Join(directory, "stop"), nil, 0600); err != nil {
			t.Error(err)
		}
		select {
		case err := <-exited:
			if err != nil {
				t.Errorf("CONNECT-UDP peer exit: %v: %s", err, output.String())
			}
		case <-time.After(5 * time.Second):
			_ = command.Process.Kill()
			<-exited
			t.Errorf("CONNECT-UDP peer did not stop: %s", output.String())
		}
	})
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-exited:
			settled = true
			t.Fatalf("CONNECT-UDP peer exited before readiness: %v: %s", err, output.String())
		case <-deadline.C:
			t.Fatal("CONNECT-UDP peer did not report readiness")
		case <-poll.C:
			data, err := os.ReadFile(filepath.Join(directory, "ready.json"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			var ready connectUDPPeerReady
			if err != nil || json.Unmarshal(data, &ready) != nil || ready.Port == 0 {
				t.Fatalf("invalid CONNECT-UDP peer readiness: %q, %v", data, err)
			}
			return ready
		}
	}
}

func readConnectUDPReceipt(t *testing.T, directory, name string, result any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, result); err != nil {
		t.Fatal(err)
	}
}

type connectUDPOriginRequest struct {
	Method                string `json:"method"`
	Path                  string `json:"path"`
	LastEventID           string `json:"last_event_id"`
	HasProxyAuthorization bool   `json:"has_proxy_authorization"`
}

func startConnectUDPOrigin(t *testing.T) (url string, root []byte, directory string) {
	t.Helper()
	directory = t.TempDir()
	python, script := os.Getenv("PHANTOM_H3_PEER_PYTHON"), os.Getenv("PHANTOM_CONNECT_UDP_ORIGIN_SCRIPT")
	if python == "" || script == "" {
		t.Fatal("CONNECT-UDP origin peer paths are required")
	}
	ready := startConnectUDPPeer(t, exec.Command(python, script, "--directory", directory), directory)
	if len(ready.RootDER) == 0 {
		t.Fatal("CONNECT-UDP origin has no root certificate")
	}
	return fmt.Sprintf("https://127.0.0.1:%d", ready.Port), ready.RootDER, directory
}

type connectUDPProxyStats struct {
	Connections uint64 `json:"connections"`
	Requests    []struct {
		Connection uint64 `json:"connection"`
		Authorized bool   `json:"authorized"`
	} `json:"requests"`
	Failures []string `json:"failures"`
}

func startConnectUDPProxy(t *testing.T, leg string, challenge bool) (template string, root []byte, directory string) {
	t.Helper()
	python, peerRoot := os.Getenv("PHANTOM_H3_PEER_PYTHON"), os.Getenv("PHANTOM_CONNECT_UDP_PEER_ROOT")
	if python == "" || peerRoot == "" {
		t.Fatal("CONNECT-UDP relay peer paths are required")
	}
	directory = t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	certificate.Subject.CommonName = "CONNECT-UDP loopback proxy"
	root, err = x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"certificate.der": root, "key.der": encodedKey} {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(python, "-m", "scripts.conformance.connect_udp_peer", "--leg", leg, "--directory", directory)
	command.Dir = peerRoot
	if challenge {
		command.Args = append(command.Args, "--challenge")
	}
	ready := startConnectUDPPeer(t, command, directory)
	if ready.Leg != leg || ready.Aioquic != "1.9.1" || ready.H2 != "4.4.1" || ready.Hpack != "4.2.0" {
		t.Fatalf("wrong CONNECT-UDP peer: %+v", ready)
	}
	return fmt.Sprintf("https://127.0.0.1:%d/.well-known/masque/udp/{target_host}/{target_port}/", ready.Port), root, directory
}
