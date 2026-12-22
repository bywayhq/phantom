// A separate process keeps the server out of client memory measurements.
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
)

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	data := make([]byte, 1<<20)
	fmt.Println(listener.Addr())
	log.Fatal(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, err := strconv.Atoi(r.URL.Path[1:])
		if err != nil || size < 0 || size > len(data) {
			http.Error(w, "invalid size", 400)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Write(data[:size])
	})))
}
