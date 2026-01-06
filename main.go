package main

import (
	"fmt"
	"net/http"
)

type AuthState struct {
	Status string `json:"status"`
}

func main() {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Authorization Server OK")
	})

	fmt.Println("Starting on :8080...")
	http.ListenAndServe(":8080", nil)
}
