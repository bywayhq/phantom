package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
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
	client := &http.Client{}
	defer client.CloseIdleConnections()
	for range count {
		start := now()
		response, err := client.Get(os.Args[1])
		if err != nil {
			log.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, int64(size)+1))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(data) != size || response.StatusCode != 200 {
			log.Fatalf("unexpected response: read %v close %v", err, closeErr)
		}
		fmt.Println(elapsedNS(start))
	}
}
