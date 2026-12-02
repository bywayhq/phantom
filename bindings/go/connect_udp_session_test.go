package phantom

import (
	"context"
	"errors"
	"testing"
)

func TestConnectUDPCheckpointRouteIdentity(t *testing.T) {
	const template = "https://127.0.0.1:1/.well-known/masque/udp/{target_host}/{target_port}/"
	config := Config{Protocol: "h3", ConnectUDP: &ConnectUDPProxy{Template: template}}
	source := hookClient(t, config)
	ctx := context.Background()
	key := [32]byte{42}
	checkpoint, err := source.ExportSession(ctx, key)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name  string
		proxy ConnectUDPProxy
		match bool
	}{
		{"explicit H3", ConnectUDPProxy{Template: template, Transport: ConnectUDPHTTP3}, true},
		{"different transport", ConnectUDPProxy{Template: template, Transport: ConnectUDPHTTP2}, false},
		{"different template", ConnectUDPProxy{Template: template + "extra"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := config
			config.ConnectUDP = &test.proxy
			receiver := hookClient(t, config)
			child, err := receiver.RestoreSession(ctx, checkpoint, key, nil)
			if child != nil {
				defer child.Close()
			}
			if test.match {
				if err != nil || child == nil {
					t.Fatalf("restore with matching route: %v", err)
				}
				return
			}
			var failure *SessionSnapshotError
			if child != nil || !errors.As(err, &failure) || failure.Kind != "incompatible" {
				t.Fatalf("restore with different route: %v", err)
			}
		})
	}
}
