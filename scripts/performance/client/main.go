package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"

	"github.com/bywayhq/phantom/bindings/go"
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
	client, err := phantom.NewBrowserWithConfig("chrome-154-windows", phantom.Config{Protocol: "h1"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	for range count {
		start := now()
		response, err := client.Do(context.Background(), phantom.NewGetRequest(os.Args[1]))
		if err != nil {
			log.Fatal(err)
		}
		data, err := response.Body.ReadAll(size)
		if err != nil || len(data) != size || response.Status != 200 {
			log.Fatalf("unexpected response: %v", err)
		}
		fmt.Println(elapsedNS(start))
	}
}
