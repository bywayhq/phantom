package phantom_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	phantom "github.com/bywayhq/phantom/bindings/go"
)

func ExampleClient_Do() {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "hello")
	}))
	defer origin.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := phantom.NewBrowser("chrome-154-windows")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer client.Close()

	response, err := client.Do(ctx, phantom.Request{Method: http.MethodGet, URL: origin.URL})
	if err != nil {
		fmt.Println(err)
		return
	}
	// ReadAll closes the body on success or failure and bounds memory use.
	data, err := response.Body.ReadAll(1024 * 1024)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("%d %s\n", response.Status, data)
	// Output: 200 hello
}

func ExampleClient_Do_requestContext() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := phantom.New(phantom.Config{
		Profile: "chrome-154-windows", Protocol: "negotiated", Context: "navigation",
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer client.Close()

	// The fetch request shares the client's connections and cookies.
	for _, request := range []phantom.Request{
		{Method: "GET", URL: "https://example.com/"},
		{Method: "GET", URL: "https://example.com/api", Context: "fetch"},
	} {
		response, err := client.Do(ctx, request)
		if err != nil {
			fmt.Println(err)
			return
		}
		// Close each body before the next request, including on a limit error.
		data, err := response.Body.ReadAll(1024 * 1024)
		if err != nil {
			fmt.Println(err)
			return
		}
		fmt.Println(response.Status, len(data))
	}
}

func ExampleClient_WebSocket() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := phantom.New(phantom.Config{
		Profile: "chrome-154-windows", Protocol: "negotiated",
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer client.Close()
	socket, err := client.WebSocket(ctx, "wss://example.com/events", phantom.WebSocketOptions{})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer socket.Abort()
	if err := socket.Write(ctx, phantom.TextMessage, []byte("hello")); err != nil {
		fmt.Println(err)
		return
	}
	kind, data, err := socket.Read(ctx)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(kind, len(data))
}
