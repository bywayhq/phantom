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

	response, err := client.Do(ctx, phantom.NewGetRequest(origin.URL))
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

	client, err := phantom.NewBrowserWithConfig("chrome-154-windows", phantom.Config{
		Timeout: 20 * time.Second,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer client.Close()

	// The fetch request shares the client's connections and cookies.
	fetch := phantom.NewRequest(http.MethodGet, "https://example.com/api")
	fetch.Context = phantom.ContextFetch
	fetch.Headers = []phantom.Header{{Name: "Referer", Value: []byte("https://example.com/")}}
	for _, request := range []phantom.Request{phantom.NewGetRequest("https://example.com/"), fetch} {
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

func ExampleNewDerivedProfile() {
	profile, err := phantom.NewDerivedProfile("chrome-154-windows", phantom.ProfileOverrides{
		TLS: phantom.TLSOverrides{CloseNotify: new(false)},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer profile.Close()

	client, err := profile.NewClient(phantom.Config{Timeout: 5 * time.Second})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer client.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Mode", r.Header.Get("Sec-Fetch-Mode"))
	}))
	defer origin.Close()

	response, err := client.Do(context.Background(), phantom.NewGetRequest(origin.URL))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer response.Body.Close()
	fmt.Println(string(response.Header("x-mode")))
	// Output: navigate
}
