package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/valyala/fasthttp"
)

func main() {
	size, err := strconv.Atoi(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	count, err := strconv.Atoi(os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	client := &fasthttp.Client{}
	defer client.CloseIdleConnections()
	for range count {
		start := time.Now()
		status, data, err := client.Get(nil, os.Args[1])
		if err != nil || len(data) != size || status != 200 {
			log.Fatalf("unexpected response: %v", err)
		}
		fmt.Println(time.Since(start).Nanoseconds())
	}
}
